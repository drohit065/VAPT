"""Scan pipeline: fetch -> detect -> enabled checks -> report.

Security rules enforced here:
- Code is only read. Scanners are static analysers; nothing from the repository is built or run.
- Each scan works in its own temporary folder, deleted in `finally`.
- The Git token is decrypted only for the clone, then wiped from the database.
- Scanner processes get a minimal environment (no DB password, no API keys, no tokens) and
  are started with an argument list, never a shell string.
"""
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone

from urllib.parse import urlsplit

from sqlalchemy.orm.attributes import flag_modified

from ..config import get_settings
from ..db import SessionLocal
from ..models import Finding, Scan
from ..normalize import (
    count_by_severity,
    dedupe,
    parse_gitleaks,
    make_finding,
    parse_trivy_secrets,
    parse_nuclei,
    parse_semgrep,
    parse_trivy_config,
    parse_trivy_vulns,
    redact_findings,
    secret_values,
    sort_key,
)
from sqlalchemy import select

from ..findings_mgmt import apply_history, open_counts
from ..config_checks import scan_config_secrets, scan_spring
from ..grouping import annotate_line_secret, group_findings, is_secret_finding
from ..notifier import notify_scan
from ..remediation import apply_remediation
from ..severity_policy import apply_policy
from ..top_actions import build_top_actions
from ..security import assert_public_registry, decrypt_token, parse_image_ref, scrub
from . import dast
from . import infra
from . import zap as zap_mod
from . import sonar as sonar_mod
from . import login as login_mod
from . import openvas as openvas_mod
from .. import hostscan
from ..settings_store import load as load_setting
from . import detect as detect_mod
from .maven_cache import NOT_FOUND, PomCache, link_home, missing_poms
from .fetch import FetchError, clone, extract_zip, remove_tree, single_top_dir

log = logging.getLogger("vapt.worker")

WORK_ROOT = os.environ.get("VAPT_WORK_DIR", "/work")
CACHE_DIR = os.environ.get("VAPT_CACHE_DIR", "/cache")

CHECK_STEPS = [
    ("code", "Code and Spring config flaws (Semgrep + built-in)"),
    ("deps", "Vulnerable dependencies (Trivy)"),
    ("secrets", "Hardcoded secrets (Gitleaks + config files)"),
    ("iac", "Docker and Terraform files (Trivy config)"),
    ("sonar", "Code quality (SonarQube)"),
    ("web", "Web security checks (headers, TLS, cookies, CORS, exposed files)"),
    ("nuclei", "Known vulnerabilities and misconfigurations (Nuclei)"),
    ("image", "Container image: vulnerabilities, secrets, misconfigurations (Trivy image)"),
    ("tls", "TLS protocols and ciphers (nmap)"),
    ("ports", "Open ports and exposed services (nmap)"),
    ("zap", "OWASP ZAP: crawl, passive scan and OpenAPI import"),
    ("authz", "Access control (no login / user A / user B)"),
    ("host_ports", "Open ports and services (nmap)"),
    ("host_tls", "TLS protocols and ciphers on every TLS port (nmap)"),
    ("host_nuclei", "Known vulnerabilities and misconfigurations (Nuclei network templates)"),
    ("openvas", "Network vulnerability scan (OpenVAS)"),
    ("ai", "AI review (Claude)"),
]
NUCLEI_TEMPLATES = os.path.join(CACHE_DIR, "nuclei-templates")


def now():
    return datetime.now(timezone.utc).isoformat()


class Steps:
    def __init__(self, db, scan: Scan):
        self.db, self.scan = db, scan

    def init(self, keys_labels):
        self.scan.steps = [{"key": k, "label": l, "status": "pending", "detail": None,
                            "started_at": None, "finished_at": None} for k, l in keys_labels]
        self._save()

    def _get(self, key):
        return next(s for s in self.scan.steps if s["key"] == key)

    def start(self, key, detail=None):
        s = self._get(key)
        s.update(status="running", started_at=now(), detail=detail)
        self._save()

    def update(self, key, detail):
        """Progress text for a running step (keeps its start time)."""
        self._get(key)["detail"] = detail
        self._save()

    def finish(self, key, status="done", detail=None):
        s = self._get(key)
        s.update(status=status, finished_at=now())
        if detail is not None:
            s["detail"] = detail
        self._save()

    def fail_running(self, detail):
        for s in self.scan.steps:
            if s["status"] == "running":
                s.update(status="failed", finished_at=now(), detail=detail)
            elif s["status"] == "pending":
                s.update(status="skipped")
        self._save()

    def _save(self):
        flag_modified(self.scan, "steps")
        self.db.commit()


def tool_env(home: str) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": home,
        "LANG": "C.UTF-8",
        "TRIVY_CACHE_DIR": os.path.join(CACHE_DIR, "trivy"),
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for k in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    return env


MAX_POM_ROUNDS = 8  # Trivy runs: each can reveal the next level of parent POMs / BOMs to download


def run_tool(cmd: list[str], cwd: str, home: str, timeout: float,
             extra_env: dict | None = None) -> subprocess.CompletedProcess:
    """extra_env carries per-call secrets (e.g. registry login) via the environment, never argv."""
    if timeout <= 5:
        raise TimeoutError("Scan time limit reached")
    try:
        return subprocess.run(cmd, cwd=cwd, env={**tool_env(home), **(extra_env or {})}, capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise TimeoutError(f"{cmd[0]} exceeded the time limit")


def _probe(cmd: list[str], home: str) -> str:
    """Short command output (versions); never fails the scan."""
    try:
        proc = subprocess.run(cmd, env=tool_env(home), capture_output=True, text=True, timeout=30,
                              stdin=subprocess.DEVNULL)
        return (proc.stdout or proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def tool_versions(checks: dict, home: str) -> dict:
    """Scanner versions and rule/database versions for the report's metadata block."""
    tools, rulesets = {}, []
    if checks.get("secrets"):
        ver = _probe(["gitleaks", "version"], home).splitlines()[:1]
        tools["gitleaks"] = ver[0] if ver else "unknown"
        rulesets.append(f"Gitleaks built-in rules ({tools['gitleaks']}) + 2 VAPT rules (OpenAI and Anthropic "
                        "key formats) + VAPT Spring config password check")
    if checks.get("deps") or checks.get("iac") or checks.get("image"):
        try:
            info = json.loads(_probe(["trivy", "version", "--format", "json"], home) or "{}")
        except ValueError:
            info = {}
        tools["trivy"] = info.get("Version") or "unknown"
        db = info.get("VulnerabilityDB") or {}
        if db:
            tools["trivy_db_updated"] = db.get("UpdatedAt")
            tools["trivy_db_downloaded"] = db.get("DownloadedAt")
            rulesets.append(f"Trivy vulnerability DB v{db.get('Version')}, updated {(db.get('UpdatedAt') or '')[:16]}Z")
        bundle = info.get("CheckBundle") or {}
        if bundle and (checks.get("iac") or checks.get("image")):
            rulesets.append(f"Trivy misconfiguration checks {(bundle.get('Digest') or '')[:19]}, downloaded "
                            f"{(bundle.get('DownloadedAt') or '')[:16]}Z")
    if checks.get("code"):
        from ..config_checks import JAVA_RULES, SPRING_SETTINGS
        rulesets.append("Semgrep Registry 'auto' ruleset (rules for the detected languages, fetched at scan time)")
        rulesets.append(f"VAPT built-in: {len(SPRING_SETTINGS)} Spring Boot settings, {len(JAVA_RULES)} Spring "
                        "Security code rules")
    if checks.get("sonar"):
        from .sonar import profile_tier
        rulesets.append(f"SonarQube Community Build built-in 'Sonar way {profile_tier()}' rule sets (bugs, "
                        "code smells, vulnerabilities, security hotspots)")
    from ..severity_policy import OVERRIDES
    rulesets.append(f"VAPT severity policy: {len(OVERRIDES)} overrides of scanner defaults")
    return {"tools": tools, "rulesets": rulesets}


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_json(path: str):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def _tail(text: str, n=300) -> str:
    text = (text or "").strip()
    return text[-n:] if text else ""


# ---------------------------------------------------------------- checks


SUPPRESSION_FILES = (".gitleaks.toml", ".gitleaksignore", ".semgrepignore")


def neutralize_suppressions(root: str) -> list[str]:
    """The scanned code must not be able to switch off or narrow our scanners (e.g. a .gitleaks.toml
    allowlisting everything). Rename such files in the scan's temporary copy only; the original
    repository / archive is never changed."""
    found = []
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            if name in SUPPRESSION_FILES:
                full = os.path.join(dirpath, name)
                if os.path.islink(full):
                    continue
                os.rename(full, os.path.join(dirpath, f".vapt-ignored{name}"))
                found.append(os.path.relpath(full, root))
    return sorted(found)


def check_code(src, out_dir, home, budget, meta: dict | None = None):
    out = os.path.join(out_dir, "semgrep.json")
    # --disable-nosem: '# nosemgrep' comments in the scanned code do not hide findings.
    cmd = ["semgrep", "scan", "--config", "auto", "--json", "--output", out, "--disable-nosem",
           "--disable-version-check", "--timeout", "30", "--max-target-bytes", "2000000",
           "--jobs", "2", "--quiet", src]
    proc = run_tool(cmd, out_dir, home, budget)
    data = _load_json(out)
    if data is None:
        raise RuntimeError(f"Semgrep failed: {_tail(proc.stderr)}")
    findings = parse_semgrep(data, src)
    errs = len(data.get("errors") or [])
    detail = f"{len(findings)} issue(s)" + (f", {errs} file(s) could not be parsed" if errs else "")
    if meta is not None:
        semgrep_meta(data, src, meta)
    spring, cov = scan_spring(src)
    findings += spring
    if cov["config_files"] or cov["java_files"]:
        detail += (f"; Spring checks: {len(spring)} issue(s) in {cov['config_files']} config and "
                   f"{cov['java_files']} Java file(s)")
    else:
        detail += "; no Spring config or Java files found"
    return findings, detail


def semgrep_meta(data: dict, src: str, meta: dict) -> None:
    """Semgrep version, files scanned / skipped and parse errors (file names only)."""
    if data.get("version"):
        meta.setdefault("tools", {})["semgrep"] = str(data["version"])
    paths = data.get("paths") or {}
    files = meta.setdefault("files", {})
    if isinstance(paths.get("scanned"), list):
        files["code_scanned"] = len(paths["scanned"])
    if isinstance(paths.get("skipped"), list):
        files["code_skipped"] = len(paths["skipped"])
    errors = data.get("errors") or []
    if errors:
        where = []
        for e in errors:
            p = e.get("path") or next((s.get("file") for s in e.get("spans") or [] if s.get("file")), "")
            if p:
                where.append(os.path.relpath(p, src) if os.path.isabs(p) else p)
        kinds = Counter(str((e.get("type")[0] if isinstance(e.get("type"), list) and e.get("type")
                             else e.get("type")) or "error") for e in errors)
        meta.setdefault("warnings", []).append(
            f"Semgrep reported {len(errors)} error(s) ({', '.join(f'{k}: {n}' for k, n in kinds.most_common(3))})"
            + (": " + ", ".join(sorted(set(where))[:5]) if where else "")
            + ". Those files were not fully checked for code flaws.")


_POM_FETCH_FAIL = re.compile(r"\[pom\] Failed to fetch.*?statusCode=(\d+)")
_POM_NO_VERSION = re.compile(r'\[pom\] Dependency version cannot be determined\.\s+GroupID="([^"]+)"\s+ArtifactID="([^"]+)"')
_POM_NOT_FOUND = NOT_FOUND


def pom_resolution_problems(log: str) -> dict:
    """What Trivy could not resolve for Maven projects, from its debug log. Versions inherited from a
    parent POM / BOM, and all transitive dependencies, need POM files from Maven Central; when those
    downloads fail Trivy silently reports fewer packages."""
    codes = _POM_FETCH_FAIL.findall(log or "")
    unresolved = sorted({f"{g}:{a}" for g, a in _POM_NO_VERSION.findall(log or "")})
    missing = sorted(set(_POM_NOT_FOUND.findall(log or "")))
    return {"failed_fetches": len(codes), "throttled": sum(1 for c in codes if c == "429"),
            "unresolved": unresolved, "missing_poms": missing}


def check_deps(src, out_dir, home, budget, notes: list | None = None):
    out = os.path.join(out_dir, "trivy-fs.json")
    # --list-all-pkgs: package relationships (direct / indirect and who pulls each one in).
    # --offline-scan: Trivy reads Maven POMs only from the shared cache ($HOME/.m2/repository), so it
    # is never rate limited; --debug: its log names each POM it could not find, which we download
    # into the cache before running it again (see maven_cache).
    cmd = ["trivy", "fs", "--scanners", "vuln", "--list-all-pkgs", "--offline-scan", "--format", "json",
           "--output", out, "--debug", "--timeout", "0s", src]
    deadline = time.monotonic() + budget
    link_home(home, CACHE_DIR)
    cache = PomCache(CACHE_DIR)
    tried: set[str] = set()
    rounds = 0
    while True:
        remaining = deadline - time.monotonic()
        cmd[cmd.index("--timeout") + 1] = f"{max(int(remaining), 1)}s"
        proc = run_tool(cmd, out_dir, home, remaining)
        rounds += 1
        missing = [c for c in missing_poms(proc.stderr) if c not in tried]
        if proc.returncode != 0 or not missing or rounds >= MAX_POM_ROUNDS or deadline - time.monotonic() < 30:
            break
        fetch_deadline = time.monotonic() + min((deadline - time.monotonic()) / 2, 300)
        fetched = 0
        for coords in missing:
            tried.add(coords)
            fetched += cache.fetch(coords, fetch_deadline)
        if not fetched:
            break
    cache.save()
    problems = pom_resolution_problems(proc.stderr)
    data = _load_json(out)
    if data is None or proc.returncode != 0:
        raise RuntimeError(f"Trivy failed: {_tail(proc.stderr)}")
    findings = parse_trivy_vulns(data)
    targets = [r.get("Target") for r in data.get("Results") or []]
    detail = f"{len(findings)} vulnerable package(s) in {len(targets)} manifest(s)"
    if not targets:
        detail = "No supported lockfiles or manifests found"
    if cache.downloaded:
        detail += f"; {cache.downloaded} Maven POM file(s) downloaded to the shared cache"
    if problems["unresolved"] or problems["missing_poms"]:
        why = ("the POM files could not be downloaded (network error or rate limit)" if cache.failed else
               "the POM files are not published on Maven Central (private or internal artifacts)")
        names = problems["unresolved"] or problems["missing_poms"]
        detail += f"; INCOMPLETE: {len(names)} Maven dependenc{'y' if len(names) == 1 else 'ies'} not checked"
        if notes is not None:
            notes.append(
                f"Dependency check is incomplete: {why}. Versions inherited from the parent POM / BOM and the "
                f"transitive dependencies of the affected packages could not be determined, so they were not "
                f"checked for vulnerabilities: {', '.join(names[:10])}"
                + (f" and {len(names) - 10} more" if len(names) > 10 else "")
                + ". Re-scan later; vulnerabilities in these packages are missing from this report.")
    return findings, detail


# Built-in Gitleaks rules plus current OpenAI / Anthropic key formats. Never a config from the scanned code.
GITLEAKS_CONFIG = r"""[extend]
useDefault = true

[[rules]]
id = "openai-api-key-v2"
description = "OpenAI API key (project, service account or admin key)"
regex = '\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,})(?:[^A-Za-z0-9_-]|$)'
secretGroup = 1
keywords = ["sk-proj-", "sk-svcacct-", "sk-admin-"]

[[rules]]
id = "anthropic-api-key-v2"
description = "Anthropic API key"
regex = '\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})(?:[^A-Za-z0-9_-]|$)'
secretGroup = 1
keywords = ["sk-ant-"]
"""


def check_secrets(src, out_dir, home, budget, has_git: bool):
    out = os.path.join(out_dir, "gitleaks.json")
    mode = "git" if has_git else "dir"
    # Not --redact: the raw values are needed (in memory only) to mask them in every other
    # finding's snippet. The report file sits in the scan's temp folder, deleted at the end.
    # Always the built-in rules, never a config from the scanned repository.
    cfg = os.path.join(out_dir, "gitleaks-config.toml")
    with open(cfg, "w") as fh:
        fh.write(GITLEAKS_CONFIG)
    ignore = os.path.join(out_dir, "gitleaks-empty-ignore")
    open(ignore, "w").close()
    cmd = ["gitleaks", mode, "--config", cfg, "--gitleaks-ignore-path", ignore, "--report-format", "json",
           "--report-path", out, "--exit-code", "0", "--no-banner", "--log-level", "error", src]
    proc = run_tool(cmd, out_dir, home, budget)
    data = _load_json(out)
    if data is None:
        if proc.returncode == 0:
            data = []
        else:
            raise RuntimeError(f"Gitleaks failed: {_tail(proc.stderr)}")
    findings = parse_gitleaks(data, src)
    secrets = secret_values(data)
    os.remove(out)
    # Low-entropy passwords in Spring config that entropy-based rules skip.
    cfg_findings, cfg_secrets = scan_config_secrets(src)
    findings += cfg_findings
    for value, shown in cfg_secrets.items():
        secrets.setdefault(value, shown)
    scope = "files and full Git history" if has_git else "files only (zip upload: no Git history)"
    detail = f"{len(data)} raw match(es) in {scope}"
    if cfg_findings:
        detail += f", {len(cfg_findings)} hardcoded password(s) in Spring config"
    return findings, detail, secrets


def check_image(info, creds, out_dir, home, budget):
    out = os.path.join(out_dir, "trivy-image.json")
    cmd = ["trivy", "image", "--image-src", "remote", "--scanners", "vuln,secret,misconfig",
           "--image-config-scanners", "misconfig,secret", "--format", "json", "--output", out, "--quiet",
           "--timeout", f"{int(budget)}s", "--", info["ref"]]
    proc = run_tool(cmd, out_dir, home, budget, extra_env=creds)
    data = _load_json(out)
    if data is None or proc.returncode != 0:
        err = _tail(proc.stderr, 400)
        if "UNAUTHORIZED" in err or "authentication required" in err or "denied" in err.lower():
            raise RuntimeError("The registry refused access: check the image name and the registry login.")
        if "MANIFEST_UNKNOWN" in err or "not found" in err.lower():
            raise RuntimeError(f"Image {info['ref']} was not found in the registry.")
        raise RuntimeError(f"Trivy image failed: {err}")
    findings = parse_trivy_vulns(data) + parse_trivy_secrets(data) + parse_trivy_config(data, None)
    meta = data.get("Metadata") or {}
    os_info = meta.get("OS") or {}
    image_meta = {
        "os": " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x),
        "digest": next((d.split("@", 1)[-1] for d in meta.get("RepoDigests") or [] if "@" in d), None),
        "eosl": bool(os_info.get("EOSL")),
    }
    if image_meta["eosl"]:
        findings.append(make_finding(
            severity="High", title=f"Base image OS is end-of-life ({image_meta['os']})", file_path=info["ref"],
            line=None, snippet=image_meta["os"], check="image", scanner="trivy", rule_id="image.eosl",
            cwe="CWE-1104", owasp="A06:2021 - Vulnerable and Outdated Components",
            description="The operating system in this image no longer receives security updates.",
            exploitation="New vulnerabilities in the OS packages will never be fixed, so the image accumulates "
                         "exploitable flaws over time.",
            recommendation="Rebuild on a supported base image version (e.g. a current Debian, Alpine or "
                           "distroless release) and rebuild regularly."))
    counts = {"vuln": sum(1 for f in findings if f["check"] == "deps"),
              "secret": sum(1 for f in findings if f["check"] == "secrets"),
              "config": sum(1 for f in findings if f["check"] == "iac")}
    detail = (f"{counts['vuln']} vulnerable package(s), {counts['secret']} secret(s), "
              f"{counts['config']} misconfiguration(s)" + (f" · {image_meta['os']}" if image_meta["os"] else ""))
    return findings, detail, image_meta


def check_iac(src, out_dir, home, budget):
    out = os.path.join(out_dir, "trivy-config.json")
    cmd = ["trivy", "config", "--format", "json", "--output", out, "--quiet",
           "--misconfig-scanners", "dockerfile,terraform", "--timeout", f"{int(budget)}s", src]
    proc = run_tool(cmd, out_dir, home, budget)
    data = _load_json(out)
    if data is None or proc.returncode != 0:
        raise RuntimeError(f"Trivy config failed: {_tail(proc.stderr)}")
    findings = parse_trivy_config(data, src)
    files = len(data.get("Results") or [])
    return findings, (f"{len(findings)} misconfiguration(s) in {files} file(s)" if files
                      else "No Dockerfiles or Terraform files found")


def ensure_nuclei_templates(out_dir, home, budget) -> str:
    """Download / refresh the Nuclei templates at most once a day into the shared cache."""
    marker = os.path.join(NUCLEI_TEMPLATES, ".vapt-updated")
    if os.path.exists(marker) and time.time() - os.path.getmtime(marker) < 86400:
        return ""
    have_old = os.path.isdir(os.path.join(NUCLEI_TEMPLATES, "http"))
    try:
        proc = run_tool(["nuclei", "-update-templates", "-update-template-dir", NUCLEI_TEMPLATES,
                         "-silent", "-nc"], out_dir, home, min(budget, 900))
        ok = proc.returncode == 0 and os.path.isdir(os.path.join(NUCLEI_TEMPLATES, "http"))
        err = _tail(proc.stderr or proc.stdout)
    except TimeoutError as e:
        ok, err = False, str(e)
    if ok:
        with open(marker, "w") as fh:
            fh.write(str(time.time()))
        return ""
    if have_old:
        return " (templates could not be updated; cached templates were used)"
    raise RuntimeError(f"Could not download Nuclei templates: {err}")


def check_nuclei(urls, out_dir, home, budget, auth: dict | None = None, protocols: str = "http,ssl"):
    started = time.monotonic()
    note = ensure_nuclei_templates(out_dir, home, budget)
    budget -= time.monotonic() - started
    targets = os.path.join(out_dir, "targets.txt")
    with open(targets, "w") as fh:
        fh.write("\n".join(urls) + "\n")
    out = os.path.join(out_dir, "nuclei.jsonl")
    cmd = ["nuclei", "-l", targets, "-t", NUCLEI_TEMPLATES,
           "-pt", protocols,                      # web: http,ssl; servers: tcp,ssl,javascript. Never code/file/headless
           "-s", "low,medium,high,critical",
           "-etags", "dos,fuzz,intrusive,bruteforce,brute-force,osint,headless",
           "-ni",                                 # no interactsh: never call out to third-party OAST servers
           "-dr",                                 # never follow redirects (could point at internal hosts)
           "-duc", "-nc", "-silent", "-or", "-jsonl", "-o", out,
           "-timeout", "10", "-retries", "1", "-rl", "30", "-c", "10", "-bs", "10",
           "-H", f"User-Agent: {dast.USER_AGENT}"]
    if auth:
        # Credentials go through a 0600 file, never on the command line.
        hdr_file = os.path.join(out_dir, "auth-headers.txt")
        fd = os.open(hdr_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write("".join(f"{k}: {v}\n" for k, v in auth.items()))
        cmd += ["-H", hdr_file]
    timed_out = False
    proc = None
    try:
        proc = run_tool(cmd, out_dir, home, budget - 5)
    except TimeoutError:
        timed_out = True
    results = []
    if os.path.exists(out):
        with open(out, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        results.append(json.loads(line))
                    except ValueError:
                        pass
    if proc is not None and proc.returncode != 0 and not results:
        raise RuntimeError(f"Nuclei failed: {_tail(proc.stderr)}")
    findings = parse_nuclei(results)
    detail = f"{len(findings)} issue(s) on {len(urls)} target(s)" + note
    if timed_out:
        detail += " (stopped at the time limit; results are partial)"
    return findings, detail


# ---------------------------------------------------------------- main entry


def run_scan(scan_id: int) -> None:
    s = get_settings()
    db = SessionLocal()
    scan = db.get(Scan, scan_id)
    if scan is None:
        db.close()
        return
    os.makedirs(WORK_ROOT, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix=f"scan-{scan_id}-", dir=WORK_ROOT)
    src_dir = os.path.join(workdir, "src")
    out_dir = os.path.join(workdir, "out")
    home = os.path.join(workdir, "home")
    for d in (src_dir, out_dir, home):
        os.makedirs(d, mode=0o700)
    token = None
    auth_a: dict = {}
    auth_b: dict = {}
    sess_a = sess_b = None
    secret_values_auth: list[str] = []
    registry_creds: dict = {}
    image_info: dict = {}
    nonlocal_deadline = [time.monotonic() + s.scan_timeout_seconds]  # host scans get a longer limit below
    host_addrs: list[dict] = []
    inventory: dict = {}
    steps = Steps(db, scan)
    notes = list(scan.notes or [])
    meta: dict = {"files": {}, "warnings": []}

    def budget():
        return nonlocal_deadline[0] - time.monotonic()

    try:
        checks = scan.checks or {}
        is_url = scan.project.source_type == "url"
        is_image = scan.project.source_type == "image"
        is_host = scan.project.source_type == "host"
        no_source = is_url or is_image or is_host  # nothing is downloaded to disk for these
        if is_host:
            nonlocal_deadline[0] = time.monotonic() + s.host_scan_timeout_seconds
        plan = [("fetch", "Connecting to targets" if is_url else "Checking image reference" if is_image
                 else "Resolving targets" if is_host else "Fetching code")]
        if not no_source:
            plan.append(("detect", "Detecting languages and frameworks"))
        plan += [(k, l) for k, l in CHECK_STEPS if checks.get(k)]
        plan += [("report", "Building report")]
        steps.init(plan)

        # 1. fetch
        project = scan.project
        if project.source_type == "git":
            steps.start("fetch", "Cloning repository")
            if scan.git_token_enc:
                token = decrypt_token(scan.git_token_enc)
            info = clone(project.source, scan.branch, token, src_dir, home, timeout=max(30, min(900, budget())),
                         allow_http_token=bool((scan.options or {}).get("http_token")))
            # Token no longer needed: wipe it from memory and the database right away.
            token = None
            scan.git_token_enc = None
            scan.commit_sha, scan.branch = info["commit"], info["branch"]
            db.commit()
            scan_root = src_dir
            has_git = True
            steps.finish("fetch", detail=f"Cloned {info['branch'] or 'default branch'} @ {(info['commit'] or '')[:12]}")
        elif is_url:
            steps.start("fetch", "Resolving and connecting to targets")
            if scan.git_token_enc:
                creds = json.loads(decrypt_token(scan.git_token_enc))
                auth_a, auth_b = creds.get("a") or {}, creds.get("b") or {}
                secret_values_auth = [v for h in (auth_a, auth_b) for v in h.values()]
                login = creds.get("login")
                if login:
                    secret_values_auth += [v for who in ("a", "b") for v in (login.get(who) or {}).values() if v]
                scan.git_token_enc = None  # wiped from the database right away; kept in memory only
                db.commit()
            else:
                login = None
            targets = []
            for u in project.source.splitlines():
                try:
                    targets.append(dast.probe(u, auth_a))
                except dast.TargetError as e:
                    notes.append(f"Skipped target: {e}")
            if not targets:
                raise FetchError("None of the targets could be reached. " + " ".join(notes[-5:]))
            if login:
                steps.start("fetch", "Logging in")
                try:
                    sess_a = login_mod.Session(login["cfg"], login["a"]["u"], login["a"]["p"], targets,
                                               secret_values_auth, "user A")
                    auth_a = sess_a.headers()
                    if login.get("b"):
                        sess_b = login_mod.Session(login["cfg"], login["b"]["u"], login["b"]["p"], targets,
                                                   secret_values_auth, "user B")
                        auth_b = sess_b.headers()
                except login_mod.LoginError as e:
                    raise FetchError(str(e))
                login = None
                notes.append(f"Logged in at {sess_a.cfg['url']} ({'HTML form' if sess_a.kind_used == 'form' else 'API'}"
                             f" login) as user A" + (" and user B" if sess_b else "") + "; the session is renewed "
                             f"every {login_mod.RELOGIN_SECONDS // 60} minutes during the scan. Session header "
                             f"names: {', '.join(auth_a)}.")
            scan.languages = []
            scan.frameworks = sorted({x for t in targets for x in dast.detect_tech(t.resp)})
            db.commit()
            scan_root, has_git = None, False
            netlocs = {urlsplit(t.url).netloc for t in targets}
            specs = dast.discover_specs(targets, auth_a, (scan.options or {}).get("specs") or [])
            spec_endpoints = [u for su, doc in specs for u in dast.spec_get_endpoints(doc, su, netlocs)]
            if specs:
                notes.append("OpenAPI spec found: " + ", ".join(su for su, _ in specs)
                             + f" ({len(spec_endpoints)} GET endpoint(s) without path parameters).")
            detail = "; ".join(f"{t.url} -> HTTP {t.resp.status}" for t in targets)
            if specs:
                detail += f"; {len(specs)} OpenAPI spec(s) found"
            steps.finish("fetch", detail=detail[:500])
        elif is_host:
            steps.start("fetch", "Resolving and checking target addresses")
            ranges = (load_setting(db, "host_scan")[0] or {}).get("private_ranges") or []
            entries = [e for e in project.source.splitlines() if e.strip()]
            try:
                host_addrs = hostscan.resolve_targets(entries, ranges, hostscan.own_networks())
            except hostscan.ValidationError as e:
                raise FetchError(str(e))
            if any(not a["private"] for a in host_addrs) and not hostscan.internet_reachable():
                raise FetchError(hostscan.NO_INTERNET)
            scan.languages, scan.frameworks = [], []
            db.commit()
            scan_root, has_git = None, False
            priv = sum(1 for a in host_addrs if a["private"])
            steps.finish("fetch", detail=f"{len(host_addrs)} address(es)" + (f", {priv} private" if priv else "")
                         + ": " + ", ".join(a["ip"] for a in host_addrs[:8]) + (" …" if len(host_addrs) > 8 else ""))
        elif is_image:
            steps.start("fetch", "Validating image reference and registry")
            image_info = parse_image_ref(project.source)
            assert_public_registry(image_info)
            if scan.git_token_enc:
                reg = json.loads(decrypt_token(scan.git_token_enc))
                registry_creds = {"TRIVY_USERNAME": reg.get("u") or "", "TRIVY_PASSWORD": reg.get("p") or ""}
                secret_values_auth = [v for v in registry_creds.values() if v]
                scan.git_token_enc = None
                db.commit()
            scan_root, has_git = None, False
            steps.finish("fetch", detail=f"{image_info['registry']}/{image_info['repo']}"
                         + (f":{image_info['tag']}" if image_info["tag"] else "")
                         + (" (registry login provided)" if registry_creds else ""))
        else:
            steps.start("fetch", "Extracting archive")
            if not scan.upload_path or not os.path.isfile(scan.upload_path):
                raise FetchError("Uploaded archive is missing.")
            meta["archive_sha256"] = file_sha256(scan.upload_path)
            meta["archive_bytes"] = os.path.getsize(scan.upload_path)
            info = extract_zip(scan.upload_path, src_dir)
            meta["files"].update(extracted=info["files"], skipped_symlinks=info["skipped_symlinks"])
            os.remove(scan.upload_path)
            scan_root = single_top_dir(src_dir)
            has_git = False
            notes.append("Git history was not scanned: a zip upload contains only the current files. A secret "
                         "that was deleted from the code but is still in the repository history is not found; "
                         "scan the Git repository URL to include history.")
            detail = f"Extracted {info['files']} file(s)"
            if info["skipped_symlinks"]:
                detail += f", skipped {info['skipped_symlinks']} symlink(s)"
            steps.finish("fetch", detail=detail)

        # 2. detect
        if not no_source:
            ignored = neutralize_suppressions(scan_root)
            if ignored:
                notes.append("Scanner suppression files in the code were ignored so they cannot hide findings: "
                             + ", ".join(ignored[:10]))
            steps.start("detect")
            found = detect_mod.detect(scan_root)
            scan.languages, scan.frameworks = found["languages"], found["frameworks"]
            db.commit()
            langs = ", ".join(l["name"] for l in found["languages"][:6]) or "none recognised"
            steps.finish("detect", detail=langs)

        # 3. checks
        all_findings: list[dict] = []
        secrets: dict[str, str] = {}

        def run_zap():
            found, detail, zap_notes = zap_mod.run(
                [t.url for t in targets], [su for su, _ in specs], (sess_a.headers() if sess_a else auth_a), bool(checks.get("zap_active")),
                budget, skip_covered=bool(checks.get("web")), scan_id=scan.id,
                refresh=sess_a.headers if sess_a else None,
                login_url=sess_a.cfg["url"] if sess_a else None)
            notes.extend(zap_notes)
            return found, detail

        def run_image():
            found, detail, meta = check_image(image_info, registry_creds, out_dir, home, budget())
            scan.languages = []
            scan.frameworks = [x for x in (meta.get("os"),) if x]
            if meta.get("digest"):
                scan.commit_sha = meta["digest"].replace("sha256:", "")[:64]
            scan.branch = image_info.get("tag") or None
            db.commit()
            return found, detail

        def run_host_ports():
            found, detail, port_notes, inv = infra.run_host_ports(
                host_addrs, out_dir, home, budget, run_tool, full=bool((scan.options or {}).get("full_ports")))
            inventory.update(inv)
            notes.extend(port_notes)
            return found, detail

        def run_host_nuclei():
            targets_n = [a["ip"] if ":" not in a["ip"] else f"[{a['ip']}]" for a in host_addrs]
            for ip, ports in inventory.items():
                host = f"[{ip}]" if ":" in ip else ip
                targets_n += [f"{host}:{p['port']}" for p in ports]
            return check_nuclei(targets_n, out_dir, home, budget(), None, protocols="tcp,ssl,javascript")

        def run_openvas():
            found, detail, ov_notes = openvas_mod.run(scan.id, host_addrs, budget,
                                                      progress=lambda d: steps.update("openvas", d))
            notes.extend(ov_notes)
            return found, detail

        def run_ports():
            found, detail, port_notes = infra.run_ports(targets, out_dir, home, budget, run_tool)
            notes.extend(port_notes)
            return found, detail
        runners = {
            "code": lambda: check_code(scan_root, out_dir, home, budget(), meta),
            "deps": lambda: check_deps(scan_root, out_dir, home, budget(), notes),
            "secrets": lambda: check_secrets(scan_root, out_dir, home, budget(), has_git),
            "iac": lambda: check_iac(scan_root, out_dir, home, budget()),
            "sonar": lambda: sonar_mod.run(scan.id, scan.project.name, scan_root, out_dir, home, budget, run_tool,
                                           all_findings, meta, notes),
            "web": lambda: (lambda f: (f, f"{len(f)} issue(s) on {len(targets)} target(s)"))(
                dast.run_web_checks(targets, budget, (sess_a.headers() if sess_a else auth_a))),
            "nuclei": lambda: check_nuclei([t.url for t in targets], out_dir, home, budget(), (sess_a.headers() if sess_a else auth_a)),
            "zap": lambda: run_zap(),
            "tls": lambda: infra.run_tls(targets, out_dir, home, budget, run_tool),
            "ports": lambda: run_ports(),
            "image": lambda: run_image(),
            "host_ports": lambda: run_host_ports(),
            "host_tls": lambda: infra.run_host_tls(host_addrs, inventory, out_dir, home, budget, run_tool),
            "host_nuclei": lambda: run_host_nuclei(),
            "openvas": lambda: run_openvas(),
            "authz": lambda: dast.run_authz(
                (scan.options or {}).get("endpoints") or (spec_endpoints + [t.url for t in targets])[:50],
                {urlsplit(t.url).netloc: t.ip for t in targets},
                {urlsplit(t.url).netloc: t.verify for t in targets},
                budget, (sess_a.headers() if sess_a else auth_a), (sess_b.headers() if sess_b else auth_b) or None),
        }
        for key, _label in CHECK_STEPS:
            if not checks.get(key):
                continue
            steps.start(key)
            if key == "ai":
                steps.finish(key, "skipped", "AI review is added in Phase 4")
                continue
            try:
                result = runners[key]()
                found_items, detail = result[0], result[1]
                if len(result) > 2:
                    secrets = result[2]
                all_findings.extend(found_items)
                steps.finish(key, detail=detail)
            except TimeoutError as e:
                steps.finish(key, "failed", str(e))
                notes.append(f"{_label} did not finish: {e}. Results may be incomplete.")
            except Exception as e:  # one scanner failing must not lose the others
                msg = scrub(str(e), *secret_values_auth)[:500]
                log.warning("scan %s: check %s failed: %s", scan_id, key, msg)
                steps.finish(key, "failed", msg)
                notes.append(f"{_label} failed: {msg}")

        # 4. report
        steps.start("report")
        versions = tool_versions(checks, home)
        meta["tools"] = {**versions["tools"], **meta.get("tools", {})}
        meta["rulesets"] = versions["rulesets"]
        for st in scan.steps or []:
            if st.get("status") == "failed":
                meta["warnings"].append(f"{st['label']} failed: {st.get('detail') or 'unknown error'}")
            elif "INCOMPLETE" in (st.get("detail") or ""):
                meta["warnings"].append(f"{st['label']}: " + st["detail"].split("INCOMPLETE", 1)[1].strip(": ")
                                        + " (see scan notes)")
        # Credentials found in the code are shown partially + fingerprint; the operator's own scan
        # credentials (login headers, registry login) are never shown at all.
        # Before masking: fingerprint the value on each secret-type line (only the fingerprint is kept),
        # so the same credential found by different rules and files can be grouped.
        for f in all_findings:
            if is_secret_finding(f):
                annotate_line_secret(f, list(secrets))
        redact_findings(all_findings, {**secrets, **{v: "REDACTED" for v in secret_values_auth if v}})
        sonar_mod.redact(meta.get("sonar"), {**secrets, **{v: "REDACTED" for v in secret_values_auth if v}})
        secrets = []
        raw_count = len(all_findings)
        final = group_findings(dedupe(all_findings), scan_root)
        for change in apply_policy(final):
            log.info("scan %s: severity policy: %s", scan_id, change)
        final.sort(key=sort_key)
        apply_remediation(final, scan_root)
        previous = db.scalars(
            select(Scan).where(Scan.project_id == scan.project_id, Scan.status == "completed",
                               Scan.id != scan.id).order_by(Scan.id.desc()).limit(1)
        ).first()
        diff = apply_history(final, previous.findings if previous else [])
        diff["previous_scan_id"] = previous.id if previous else None
        scan.diff = diff
        meta["raw_count"], meta["unique_count"] = raw_count, len(final)
        meta["top_actions"] = build_top_actions(final)
        scan.meta = meta
        for f in final:
            db.add(Finding(scan_id=scan.id, **{k: v for k, v in f.items() if not k.startswith("_")}))
        scan.counts = open_counts(final)
        scan.notes = notes
        detail = f"{len(final)} unique issue(s)" + (f" from {raw_count} raw scanner match(es)"
                                                     if raw_count != len(final) else "")
        if previous:
            detail += f"; vs scan #{previous.id}: {diff['new']} new, {diff['fixed']} fixed"
        steps.finish("report", detail=detail)
        scan.status = "completed"
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
        log.info("scan %s completed with %s findings", scan_id, len(final))
    except Exception as e:
        db.rollback()
        msg = scrub(str(e), token, *secret_values_auth)[:1000] or e.__class__.__name__
        log.warning("scan %s failed: %s", scan_id, msg)
        scan = db.get(Scan, scan_id)
        steps.scan = scan
        steps.fail_running(msg)
        scan.status = "failed"
        scan.error = msg
        scan.notes = notes
        scan.meta = meta
        scan.finished_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        token = None
        auth_a, auth_b, secret_values_auth = {}, {}, []
        sess_a = sess_b = None
        remove_tree(workdir)
        try:
            scan = db.get(Scan, scan_id)
            if scan.upload_path and os.path.exists(scan.upload_path):
                os.remove(scan.upload_path)
            scan.upload_path = None
            scan.git_token_enc = None
            db.commit()
            if scan.status in ("completed", "failed"):
                notify_scan(db, scan)
        finally:
            db.close()
