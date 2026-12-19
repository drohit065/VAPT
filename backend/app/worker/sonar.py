"""Optional SonarQube check: code quality (bugs, code smells, duplication) plus SonarQube's own
security rules.

How a scan uses it:
- The worker logs in to the SonarQube server as admin (SONAR_ADMIN_PASSWORD; on a fresh server the
  default admin/admin password is changed to it once) or uses SONAR_TOKEN for an external server.
- A short-lived analysis token is created for each scan and revoked afterwards. It reaches the scanner
  through the environment, never the command line.
- The code is analysed under a per-scan project key; results are read back over the Web API and the
  SonarQube project (which holds a copy of the source code) is deleted, so no code stays on the
  SonarQube server after the scan.
- Code-quality results go to scan.meta["sonar"], kept apart from security findings. Only SonarQube
  "Vulnerability" issues become findings, and those already reported by another check at the same
  place are merged instead of duplicated. Hardcoded-secret rules are left to the secrets check.
"""
from __future__ import annotations

import base64
import json
import glob
import os
import re
import secrets as pysecrets
import shutil
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter

from .. import sonar_files
from ..normalize import make_finding, read_snippet
from ..security import scrub

SCANNER_HOME = "/opt/sonar-scanner"
# The scanner is started with its own Java directly, not through the `sonar-scanner` shell launcher:
# the launcher's `[ -x ]` checks fail on hosts with an old runc / libseccomp.
SCANNER_MAIN = "org.sonarsource.scanner.cli.Main"
JAVA = "/opt/sonar-scanner/jre/bin/java"  # the scanner bundle's own Java runtime
CNES_JAR = "/opt/cnes-report/sonar-cnes-report.jar"  # CNES Report: Word / Excel / CSV / Markdown export
MAX_ISSUES = 10000            # SonarQube's Web API returns at most 10,000 issues per search
MAX_RULE_GROUPS = 300
MAX_LOCATIONS = 20
EXCLUSIONS = ",".join([
    "**/node_modules/**", "**/vendor/**", "**/bower_components/**", "**/dist/**", "**/build/**",
    "**/target/**", "**/.git/**", "**/*.min.js", "**/*.min.css", "**/*.map",
])
# Files in the scanned code that could change what SonarQube analyses (exclusions, host URL...).
PROJECT_FILES = ("sonar-project.properties", ".sonarcloud.properties", ".sonar")

TYPE_ORDER = {"BUG": 0, "VULNERABILITY": 1, "CODE_SMELL": 2}
SEV_ORDER = {"BLOCKER": 0, "CRITICAL": 1, "HIGH": 1, "MAJOR": 2, "MEDIUM": 2, "MINOR": 3, "LOW": 3, "INFO": 4}
# SonarQube severity -> report severity for Vulnerability issues that become findings.
FINDING_SEV = {"BLOCKER": "Critical", "CRITICAL": "High", "HIGH": "High", "MAJOR": "Medium",
               "MEDIUM": "Medium", "MINOR": "Low", "LOW": "Low", "INFO": "Low"}
TYPE_LABEL = {"BUG": "Bug", "VULNERABILITY": "Vulnerability", "CODE_SMELL": "Code smell"}
MEASURES = ["ncloc", "bugs", "vulnerabilities", "code_smells", "security_hotspots",
            "duplicated_lines_density", "reliability_rating", "security_rating", "sqale_rating", "sqale_index"]


PROFILE_TIERS = ("core", "extended", "comprehensive")


class SonarError(RuntimeError):
    pass


def profile_tier() -> str:
    """Which built-in rule set to use: SonarQube 2026 ships 'Sonar way core' (its default, fewest rules),
    'extended' and 'comprehensive'. Comprehensive is the default here: closest to the classic
    'Sonar way' results most teams know (unused fields, naming, generic exceptions...)."""
    tier = os.environ.get("SONAR_PROFILE", "").strip().lower() or "comprehensive"
    return tier if tier in PROFILE_TIERS else "comprehensive"


def apply_profiles(api: "Client", key: str, name: str) -> list[str]:
    """Creates the project and attaches the chosen built-in profile for every language that has one.
    Languages without that tier keep their server default. Returns the languages changed."""
    api.call("/api/projects/create", {"project": key, "name": name}, post=True)
    wanted = f"sonar way {profile_tier()}"
    changed = []
    for p in api.call("/api/qualityprofiles/search").get("profiles", []):
        if p.get("name", "").lower() == wanted and not p.get("isDefault"):
            api.call("/api/qualityprofiles/add_project", {"language": p["language"], "qualityProfile": p["name"],
                                                          "project": key}, post=True)
            changed.append(p["language"])
    return changed


def configured() -> bool:
    return bool(os.environ.get("SONAR_URL", "").strip())


class Client:
    def __init__(self, url: str, user: str | None = None, password: str | None = None, token: str | None = None):
        self.url = url.rstrip("/")
        cred = f"{token}:" if token else f"{user}:{password}"
        self._auth = "Basic " + base64.b64encode(cred.encode()).decode()

    def call(self, path: str, params: dict | None = None, post: bool = False, timeout: float = 30):
        query = urllib.parse.urlencode({k: v for k, v in (params or {}).items() if v is not None})
        url = self.url + path
        data = None
        if post:
            data = query.encode()
        elif query:
            url += "?" + query
        req = urllib.request.Request(url, data=data, method="POST" if post else "GET",
                                     headers={"Authorization": self._auth})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = "; ".join(x.get("msg", "") for x in json.loads(e.read()).get("errors", []))
            except Exception:
                pass
            raise SonarError(f"SonarQube API {path} returned HTTP {e.code}" + (f": {detail}" if detail else ""))
        except (urllib.error.URLError, OSError) as e:
            raise SonarError(f"SonarQube server not reachable at {self.url}: {getattr(e, 'reason', e)}")
        return json.loads(body) if body else {}


def wait_until_up(url: str, budget) -> str:
    """Waits for the server (it needs a few minutes after a restart); returns its version."""
    anon = Client(url, token="")
    end = time.monotonic() + min(300, max(0, budget() - 120))
    last = "not reachable"
    while True:
        try:
            st = anon.call("/api/system/status", timeout=10)
            if st.get("status") == "UP":
                return st.get("version") or "unknown"
            last = st.get("status") or "unknown"
        except SonarError as e:
            last = str(e)
        if time.monotonic() > end:
            raise SonarError(f"SonarQube is not ready ({last}). If it was just started, wait a few minutes "
                             "and scan again.")
        time.sleep(5)


def admin_client(url: str) -> Client:
    """Admin API client. On a fresh server, replaces the default admin password once."""
    pw = os.environ.get("SONAR_ADMIN_PASSWORD", "")
    if not pw:
        raise SonarError("SONAR_ADMIN_PASSWORD (or SONAR_TOKEN) is not set for the worker.")
    admin = Client(url, "admin", pw)
    if admin.call("/api/authentication/validate").get("valid"):
        return admin
    default = Client(url, "admin", "admin")
    if not default.call("/api/authentication/validate").get("valid"):
        raise SonarError("Cannot log in to SonarQube as admin: SONAR_ADMIN_PASSWORD does not match the "
                         "server's admin password.")
    default.call("/api/users/change_password", {"login": "admin", "previousPassword": "admin",
                                                "password": pw}, post=True)
    if not admin.call("/api/authentication/validate").get("valid"):
        raise SonarError("SonarQube admin password could not be set (it needs 12+ characters with upper and "
                         "lower case letters, a digit and a special character).")
    return admin


def neutralize_project_files(root: str) -> list[str]:
    """SonarQube settings files in the scanned code are ignored so they cannot exclude code."""
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git")]
        for name in list(filenames) + list(dirnames):
            if name in PROJECT_FILES:
                p = os.path.join(dirpath, name)
                try:
                    if os.path.isdir(p) and not os.path.islink(p):
                        shutil.rmtree(p)
                    else:
                        os.remove(p)
                    found.append(os.path.relpath(p, root))
                except OSError:
                    pass
    return found


def _rel(component: str, key: str) -> str:
    return component[len(key) + 1:] if component.startswith(key + ":") else component.split(":", 1)[-1]


def _sev(issue: dict) -> str:
    """Highest severity of the issue (new 'impacts' model first, legacy severity as fallback)."""
    sevs = [i.get("severity") for i in issue.get("impacts") or [] if i.get("severity")]
    if issue.get("severity"):
        sevs.append(issue["severity"])
    return min(sevs, key=lambda s: SEV_ORDER.get(s, 9)) if sevs else "INFO"


_LITERAL = re.compile(r'"([^"]{13,})"')


def safe_message(msg: str) -> str:
    """Messages can quote string literals from the code (e.g. 'duplicating this literal "..."');
    long literals are shortened so values such as passwords are not copied into the report."""
    return _LITERAL.sub(lambda m: '"' + m.group(1)[:6] + '…"', msg or "")


def group_issues(issues: list[dict], rules: dict, key: str) -> list[dict]:
    groups: dict[str, dict] = {}
    for it in issues:
        g = groups.get(it["rule"])
        if g is None:
            r = rules.get(it["rule"]) or {}
            g = groups[it["rule"]] = {"rule": it["rule"], "name": r.get("name") or it["rule"],
                                      "lang": r.get("langName") or r.get("lang") or "",
                                      "type": it.get("type") or "CODE_SMELL", "severity": _sev(it),
                                      "count": 0, "message": safe_message(it.get("message")), "locations": []}
        g["count"] += 1
        if SEV_ORDER.get(_sev(it), 9) < SEV_ORDER.get(g["severity"], 9):
            g["severity"] = _sev(it)
        if len(g["locations"]) < MAX_LOCATIONS:
            path = _rel(it.get("component", ""), key)
            g["locations"].append(f"{path}:{it['line']}" if it.get("line") else path)
    out = sorted(groups.values(), key=lambda g: (TYPE_ORDER.get(g["type"], 9), SEV_ORDER.get(g["severity"], 9),
                                                 -g["count"]))
    return out[:MAX_RULE_GROUPS]


def group_hotspots(hotspots: list[dict], key: str) -> list[dict]:
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    groups: dict[str, dict] = {}
    for h in hotspots:
        rk = h.get("ruleKey") or h.get("securityCategory") or "hotspot"
        g = groups.setdefault(rk, {"rule": rk, "category": h.get("securityCategory") or "",
                                   "probability": h.get("vulnerabilityProbability") or "LOW", "count": 0,
                                   "message": safe_message(h.get("message")), "locations": []})
        g["count"] += 1
        if order.get(h.get("vulnerabilityProbability"), 9) < order.get(g["probability"], 9):
            g["probability"] = h["vulnerabilityProbability"]
        if len(g["locations"]) < MAX_LOCATIONS:
            path = _rel(h.get("component", ""), key)
            g["locations"].append(f"{path}:{h['line']}" if h.get("line") else path)
    return sorted(groups.values(), key=lambda g: (order.get(g["probability"], 9), -g["count"]))


def vulnerability_findings(issues: list[dict], rules: dict, key: str, root: str,
                           existing: list[dict]) -> tuple[list[dict], int]:
    """SonarQube Vulnerability issues as findings. An issue at the same place as an existing code finding
    (same file, line within 2) is merged into it. Secret rules are skipped (the secrets check reports
    those with fingerprints and grouping)."""
    by_file: dict[str, list[dict]] = {}
    for f in existing:
        if f.get("line") is not None:
            by_file.setdefault(f["file_path"], []).append(f)
    out, merged = [], 0
    for it in issues:
        if it.get("type") != "VULNERABILITY" or it["rule"].startswith("secrets:"):
            continue
        path, line = _rel(it.get("component", ""), key), it.get("line")
        same = next((f for f in by_file.get(path, []) if line is not None and abs(f["line"] - line) <= 2), None)
        if same is not None:
            if "sonarqube" not in same["scanners"]:
                same["scanners"].append("sonarqube")
            merged += 1
            continue
        r = rules.get(it["rule"]) or {}
        out.append(make_finding(
            severity=FINDING_SEV.get(_sev(it), "Low"),
            title=r.get("name") or it.get("message") or it["rule"],
            file_path=path, line=line,
            snippet=read_snippet(root, path, line, line) if line else None,
            description=f"{safe_message(it.get('message'))}\n\nSonarQube rule {it['rule']}.",
            check="code", scanner="sonarqube", rule_id=it["rule"],
        ))
    return out, merged


def run(scan_id: int, project_name: str, root: str, out_dir: str, home: str, budget, run_tool,
        existing: list[dict], meta: dict, notes: list) -> tuple[list[dict], str]:
    url = os.environ.get("SONAR_URL", "").strip()
    if not url:
        raise SonarError("SonarQube is not configured on this server (SONAR_URL is empty).")
    version = wait_until_up(url, budget)
    ext_token = os.environ.get("SONAR_TOKEN", "").strip()
    api = Client(url, token=ext_token) if ext_token else admin_client(url)
    key = f"vapt-scan-{scan_id}-{pysecrets.token_hex(3)}"
    token_name = None
    try:
        if ext_token:
            token = ext_token
        else:
            token_name = f"{key}-token"
            # A user token (not an analysis-only token): CNES Report reads the results with it as well.
            token = api.call("/api/user_tokens/generate", {"name": token_name, "type": "USER_TOKEN"},
                             post=True)["token"]
        if not ext_token:
            apply_profiles(api, key, project_name[:200] or key)
        ignored = neutralize_project_files(root)
        if ignored:
            notes.append("SonarQube settings files in the code were ignored so they cannot exclude code: "
                         + ", ".join(ignored[:10]))
        empty = os.path.join(out_dir, "sonar-empty")
        work = os.path.join(out_dir, "scannerwork")
        props = os.path.join(out_dir, "sonar-empty.properties")
        os.makedirs(empty, exist_ok=True)
        open(props, "w").close()
        cache = os.environ.get("VAPT_CACHE_DIR", "/cache")
        jars = sorted(glob.glob(os.path.join(SCANNER_HOME, "lib", "sonar-scanner-cli-*.jar")))
        if not jars:
            raise SonarError("SonarScanner is not installed in the worker image")
        cmd = [JAVA, "-Djava.awt.headless=true", "-Xmx1536m", "-classpath", jars[-1],
               f"-Dscanner.home={SCANNER_HOME}", f"-Dproject.home={root}", SCANNER_MAIN,
               f"-Dsonar.host.url={url}", f"-Dsonar.projectKey={key}",
               f"-Dsonar.projectName={project_name[:200] or key}", "-Dsonar.sources=.",
               f"-Dproject.settings={props}", f"-Dsonar.working.directory={work}",
               f"-Dsonar.java.binaries={empty}", "-Dsonar.scm.disabled=true",
               f"-Dsonar.exclusions={EXCLUSIONS}", "-Dsonar.scanner.skipJreProvisioning=true",
               f"-Dsonar.scanner.javaExePath={JAVA}",
               "-Dsonar.scanner.metadataFilePath=" + os.path.join(out_dir, "report-task.txt")]
        env = {"SONAR_TOKEN": token, "SONAR_USER_HOME": os.path.join(cache, "sonar")}
        proc = run_tool(cmd, root, home, budget(), env)
        task_file = os.path.join(out_dir, "report-task.txt")
        if proc.returncode != 0 or not os.path.isfile(task_file):
            lines = (proc.stdout or "").splitlines() + (proc.stderr or "").splitlines()
            tail = [l.split("ERROR", 1)[-1].strip() for l in lines
                    if ("ERROR" in l or l.startswith("Caused by")) and "Re-run SonarScanner" not in l
                    and l.split("ERROR", 1)[-1].strip()][-3:]
            raise SonarError("SonarScanner failed: " + (" ".join(tail) or f"exit code {proc.returncode}")[:400])
        task_id = None
        for line in open(task_file):
            if line.startswith("ceTaskId="):
                task_id = line.split("=", 1)[1].strip()
        status = None
        while task_id:
            if budget() < 20:
                raise TimeoutError("SonarQube did not finish processing the analysis in time")
            status = api.call("/api/ce/task", {"id": task_id}).get("task", {}).get("status")
            if status in ("SUCCESS", "FAILED", "CANCELED"):
                break
            time.sleep(3)
        if status != "SUCCESS":
            raise SonarError(f"SonarQube could not process the analysis (status {status}).")
        result, findings, merged = collect(api, key, root, existing)
        try:
            result["report_zip"] = cnes_report(url, token, key, scan_id, out_dir, home, budget, run_tool)
        except (SonarError, TimeoutError, OSError) as e:
            notes.append("The SonarQube report files (CNES Report: Word, Excel, CSV) could not be created: "
                         + scrub(str(e), token)[:300])
        result["server_version"] = version
        result["profile"] = f"Sonar way {profile_tier()}" if not ext_token else "server default"
        meta["sonar"] = result
        meta.setdefault("tools", {})["sonarqube"] = version
        c = result["counts"]
        detail = (f"{c.get('BUG', 0)} bug(s), {c.get('VULNERABILITY', 0)} vulnerability(ies), "
                  f"{c.get('CODE_SMELL', 0)} code smell(s), {result['hotspots']['total']} security hotspot(s) "
                  f"to review")
        dup = result["measures"].get("duplicated_lines_density")
        if dup is not None:
            detail += f"; {dup}% duplicated lines"
        if findings or merged:
            detail += f"; {len(findings)} new security finding(s), {merged} already reported by other checks"
        return findings, detail
    finally:
        for call, params in (("/api/projects/delete", {"project": key}),
                             ("/api/user_tokens/revoke", {"name": token_name} if token_name else None)):
            if params:
                try:
                    api.call(call, params, post=True)
                except SonarError:
                    pass


def cnes_report(url: str, token: str, key: str, scan_id: int, out_dir: str, home: str, budget, run_tool) -> dict:
    """Runs CNES Report against the analysed project (before it is deleted) and zips its output
    (analysis report .docx and .md, issues .xlsx and .csv, quality configuration) for download."""
    out = os.path.join(out_dir, "cnes")
    os.makedirs(out, exist_ok=True)
    # The token only exists for this scan and is revoked right after; it never leaves the worker.
    cmd = [JAVA, "-Xmx1g", "-jar", CNES_JAR, "-s", url, "-t", token, "-p", key, "-o", out,
           "-a", "VAPT Scanner", "-l", "en_US"]
    proc = run_tool(cmd, out, home, min(600, budget()))
    files = sorted(os.path.relpath(os.path.join(d, f), out) for d, _, fs in os.walk(out) for f in fs)
    if not files:
        lines = [l for l in ((proc.stdout or "") + "\n" + (proc.stderr or "")).splitlines() if l.strip()]
        raise SonarError("CNES Report produced no files: " + scrub(" ".join(lines[-3:]), token)[:300])
    dest = sonar_files.report_path(scan_id)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".tmp"
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in files:
            z.write(os.path.join(out, rel), arcname=rel)
    os.replace(tmp, dest)
    return {"files": files, "bytes": os.path.getsize(dest)}


def collect(api: Client, key: str, root: str, existing: list[dict]):
    m = api.call("/api/measures/component", {"component": key, "metricKeys": ",".join(MEASURES)})
    measures = {x["metric"]: x.get("value") for x in (m.get("component") or {}).get("measures", [])}
    issues, rules, page, total = [], {}, 1, 0
    while len(issues) < MAX_ISSUES:
        r = api.call("/api/issues/search", {"componentKeys": key, "resolved": "false", "ps": 500, "p": page,
                                            "additionalFields": "rules"})
        total = (r.get("paging") or {}).get("total", r.get("total", 0))
        for rule in r.get("rules") or []:
            rules[rule["key"]] = rule
        batch = r.get("issues") or []
        issues += batch
        if not batch or len(issues) >= total:
            break
        page += 1
    hotspots, page = [], 1
    while len(hotspots) < MAX_ISSUES:
        r = api.call("/api/hotspots/search", {"project": key, "status": "TO_REVIEW", "ps": 500, "p": page})
        batch = r.get("hotspots") or []
        hotspots += batch
        if not batch or len(hotspots) >= (r.get("paging") or {}).get("total", 0):
            break
        page += 1
    counts = Counter(i.get("type") or "CODE_SMELL" for i in issues)
    sev = Counter(_sev(i) for i in issues)
    findings, merged = vulnerability_findings(issues, rules, key, root, existing)
    return ({
        "measures": measures,
        "total": total,
        "truncated": total > len(issues),
        "counts": dict(counts),
        "by_severity": dict(sev),
        "rules": group_issues(issues, rules, key),
        "hotspots": {"total": len(hotspots), "groups": group_hotspots(hotspots, key)},
    }, findings, merged)


def redact(result: dict, mapping: dict) -> None:
    """Masks known secret values (found by the secrets check) in stored SonarQube messages."""
    if not result or not mapping:
        return
    for g in result.get("rules", []) + result.get("hotspots", {}).get("groups", []):
        for v, label in mapping.items():
            if v and len(v) >= 4 and v in (g.get("message") or ""):
                g["message"] = g["message"].replace(v, label or "***")
