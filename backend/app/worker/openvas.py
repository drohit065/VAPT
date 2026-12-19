"""OpenVAS (Greenbone Community Edition) network vulnerability scan for Server / IP scans.

The worker talks to gvmd over its Unix socket with GMP (Greenbone Management Protocol: XML over a
stream). A tiny client is used instead of python-gvm, so the worker image needs no extra packages.
Greenbone's web UI is not deployed; nothing of OpenVAS is reachable from outside the Docker host.

Flow per scan: create target (the already validated IP addresses, "Consider Alive", all IANA TCP
ports) -> create task ("Full and fast" config, OpenVAS scanner) -> start -> poll -> read results with
QoD >= 70 -> delete task and target. Parsing functions are pure and unit tested.
"""
from __future__ import annotations

import os
import socket
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

from ..knowledge import A06
from ..normalize import make_finding

SOCKET = os.environ.get("GVMD_SOCKET", "/run/gvmd/gvmd.sock")
USERNAME = os.environ.get("OPENVAS_USERNAME", "admin")
# Feed object ids (stable across Greenbone releases).
CONFIG_FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
SCANNER_OPENVAS = "08b69003-5fc2-4037-a479-93b440211c73"
PORTLIST_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
MIN_QOD = 70
POLL_SECONDS = 15


class OpenVASError(RuntimeError):
    pass


def available() -> bool:
    return os.path.exists(SOCKET)


# ---------------------------------------------------------------- GMP client


class GMP:
    def __init__(self, path: str = SOCKET, timeout: float = 120):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        try:
            self.sock.connect(path)
        except OSError as e:
            self.sock.close()
            raise OpenVASError(f"Cannot connect to OpenVAS (gvmd) at {path}: {e}")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def send(self, xml: str) -> ET.Element:
        self.sock.sendall(xml.encode("utf-8"))
        parser = ET.XMLPullParser(events=("start", "end"))
        depth = 0
        root = None
        while True:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise OpenVASError("gvmd closed the connection")
            parser.feed(chunk)
            for event, elem in parser.read_events():
                if event == "start":
                    depth += 1
                    if root is None:
                        root = elem
                else:
                    depth -= 1
                    if depth == 0:
                        return root

    def cmd(self, xml: str, ok=("200", "201", "202")) -> ET.Element:
        resp = self.send(xml)
        if resp.get("status") not in ok:
            raise OpenVASError(f"{resp.tag}: {resp.get('status')} {resp.get('status_text', '')}".strip())
        return resp

    def authenticate(self, username: str, password: str) -> None:
        resp = self.send(f"<authenticate><credentials><username>{escape(username)}</username>"
                         f"<password>{escape(password)}</password></credentials></authenticate>")
        if resp.get("status") != "200":
            raise OpenVASError("OpenVAS login failed: check OPENVAS_PASSWORD in .env")


# ---------------------------------------------------------------- parsing (pure)


def parse_tags(tags: str | None) -> dict:
    """NVT tags "k=v|k=v" -> dict (values may contain '=')."""
    out = {}
    for part in (tags or "").split("|"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def severity_label(score: float) -> str | None:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return None


def _text(elem, path, default=""):
    found = elem.find(path)
    return (found.text or "").strip() if found is not None and found.text else default


def parse_results(report: ET.Element, min_qod: int = MIN_QOD) -> list[dict]:
    """GMP get_reports response -> [{oid, name, host, hostname, port, score, vector, qod, cves, tags,
    solution, solution_type, output}] for results with a severity above 0."""
    out = []
    for r in report.iter("result"):
        if r.find("nvt") is None:
            continue
        try:
            score = float(_text(r, "severity", "0") or 0)
        except ValueError:
            score = 0.0
        try:
            qod = int(_text(r, "qod/value", "0") or 0)
        except ValueError:
            qod = 0
        if score <= 0 or qod < min_qod:
            continue
        nvt = r.find("nvt")
        host_el = r.find("host")
        host = (host_el.text or "").strip() if host_el is not None and host_el.text else ""
        hostname = _text(r, "host/hostname")
        vector = ""
        for sev in nvt.iter("severity"):
            vector = _text(sev, "value") or vector
        cves = sorted({ref.get("id") for ref in nvt.iter("ref") if (ref.get("type") or "").lower() == "cve"
                       and ref.get("id")})
        sol = nvt.find("solution")
        out.append({
            "oid": nvt.get("oid") or "",
            "name": _text(nvt, "name") or _text(r, "name") or "OpenVAS finding",
            "host": host, "hostname": hostname, "port": _text(r, "port"),
            "score": round(score, 1), "vector": vector, "qod": qod, "cves": cves,
            "tags": parse_tags(_text(nvt, "tags")),
            "solution": (sol.text or "").strip() if sol is not None and sol.text else "",
            "solution_type": sol.get("type", "") if sol is not None else "",
            "output": _text(r, "description"),
        })
    return out


def to_findings(results: list[dict], target_of: dict[str, str]) -> list[dict]:
    findings = []
    for r in results:
        sev = severity_label(r["score"])
        if not sev:
            continue
        tags = r["tags"]
        where_host = r["host"] + (f" ({target_of[r['host']]})" if target_of.get(r["host"]) not in (None, r["host"]) else "")
        port = r["port"]
        where = where_host if not port or port.startswith("general") else f"{where_host}:{port}"
        desc = " ".join(x for x in (tags.get("summary"), tags.get("insight")) if x)
        if r["cves"]:
            desc += (" " if desc else "") + "CVE: " + ", ".join(r["cves"][:15]) + ("…" if len(r["cves"]) > 15 else "")
        if tags.get("affected"):
            desc += f" Affected: {tags['affected']}"
        vector = r["vector"] if r["vector"].startswith("CVSS:3") or r["vector"].startswith("CVSS:4") else None
        fix = r["solution"] or "Apply the vendor update or configuration change for the affected service."
        if r["solution_type"]:
            fix = f"[{r['solution_type']}] {fix}"
        findings.append(make_finding(
            severity=sev, title=r["name"], file_path=where, line=None,
            snippet=(r["output"] or "")[:4000] or f"OpenVAS detection (QoD {r['qod']}%)",
            description=desc or r["name"], check="openvas", scanner="openvas",
            rule_id=f"openvas.{r['oid']}" if r["oid"] else "openvas",
            cwe=None, owasp=A06, exploitation=tags.get("impact") or None, recommendation=fix,
            cvss_score=r["score"], cvss_vector=vector,
        ))
    return findings


# ---------------------------------------------------------------- orchestration


def ready(g: GMP) -> None:
    """The scan config only exists once gvmd has loaded the feed (first start: 1-2 hours)."""
    resp = g.send(f'<get_configs config_id="{CONFIG_FULL_AND_FAST}" families="0"/>')
    cfg = resp.find("config")
    if resp.get("status") != "200" or cfg is None:
        raise OpenVASError("OpenVAS is still loading its vulnerability database (the first start takes "
                           "1-2 hours). Try again later.")
    nvts = _text(cfg, "nvt_count", "0")
    if not nvts.isdigit() or int(nvts) < 1000:
        raise OpenVASError("OpenVAS is still loading its vulnerability tests. Try again later.")


def run(scan_id: int, addresses: list[dict], budget, progress=None) -> tuple[list[dict], str, list[str]]:
    """addresses: [{"target", "ip"}] already validated. Returns (findings, detail, notes)."""
    password = os.environ.get("OPENVAS_PASSWORD", "")
    if not password:
        raise OpenVASError("OPENVAS_PASSWORD is not set for the worker.")
    if not available():
        raise OpenVASError("OpenVAS is not running on this server (enable the 'openvas' profile).")
    ips = [a["ip"] for a in addresses]
    target_of = {a["ip"]: a["target"] for a in addresses}
    notes: list[str] = []
    name = f"prismx-shield-scan-{scan_id}-{int(time.time())}"
    task_id = target_id = None
    timed_out = False
    with GMP() as g:
        g.authenticate(USERNAME, password)
        ready(g)
        try:
            target_id = g.cmd(
                f"<create_target><name>{escape(name)}</name><hosts>{escape(','.join(ips))}</hosts>"
                f'<port_list id="{PORTLIST_IANA_TCP}"/><alive_tests>Consider Alive</alive_tests>'
                "</create_target>").get("id")
            task_id = g.cmd(
                f"<create_task><name>{escape(name)}</name>"
                f'<config id="{CONFIG_FULL_AND_FAST}"/><target id={quoteattr(target_id)}/>'
                f'<scanner id="{SCANNER_OPENVAS}"/>'
                "<preferences>"
                "<preference><scanner_name>max_hosts</scanner_name><value>10</value></preference>"
                "<preference><scanner_name>max_checks</scanner_name><value>4</value></preference>"
                "</preferences></create_task>").get("id")
            report_id = _text(g.cmd(f"<start_task task_id={quoteattr(task_id)}/>"), "report_id")
            status = "Requested"
            while True:
                if budget() < 120:
                    g.send(f"<stop_task task_id={quoteattr(task_id)}/>")
                    timed_out = True
                    time.sleep(5)
                    break
                time.sleep(POLL_SECONDS)
                task = g.cmd(f"<get_tasks task_id={quoteattr(task_id)}/>").find("task")
                status = _text(task, "status")
                prog = _text(task, "progress", "0")
                if progress:
                    progress(f"OpenVAS: {status.lower()}" + (f", {prog}%" if prog.lstrip("-").isdigit()
                                                            and int(prog) >= 0 else ""))
                if status in ("Done", "Stopped", "Interrupted"):
                    break
            if status == "Interrupted":
                notes.append("The OpenVAS scan was interrupted; its results may be incomplete.")
            report = g.cmd(f'<get_reports report_id={quoteattr(report_id)} details="1" ignore_pagination="1" '
                           f'filter="apply_overrides=0 min_qod={MIN_QOD} levels=chml rows=-1 first=1"/>')
            results = parse_results(report)
            for err in report.iter("error"):
                msg = _text(err, "description")
                if msg:
                    notes.append(f"OpenVAS error on {_text(err, 'host') or 'a host'}: {msg[:200]}")
        finally:
            for xml in ([f'<delete_task task_id={quoteattr(task_id)} ultimate="1"/>'] if task_id else []) + \
                       ([f'<delete_target target_id={quoteattr(target_id)} ultimate="1"/>'] if target_id else []):
                try:
                    g.send(xml)
                except (OSError, OpenVASError):
                    pass
    findings = to_findings(results, target_of)
    hosts = len({r["host"] for r in results})
    detail = f"{len(findings)} issue(s) on {len(ips)} address(es)" + (f", {hosts} with findings" if results else "")
    if timed_out:
        detail += " (stopped at the time limit; results are partial)"
    return findings, detail, notes

