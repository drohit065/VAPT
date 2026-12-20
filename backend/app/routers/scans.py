import json
import os
import re
import uuid
import zipfile
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth import CurrentUser, audit, client_ip, require_role, require_user
from ..config import get_settings
from ..db import get_db
from ..models import Finding, Project, Scan
from ..scope import scan_scope
from ..security import (
    ValidationError,
    assert_public_host,
    assert_public_registry,
    assert_public_target,
    canonical_repo_source,
    encrypt_token,
    project_name_from_url,
    parse_auth_headers,
    parse_login,
    parse_image_ref,
    target_project_name,
    validate_branch,
    validate_endpoints,
    git_url_allows_token,
    validate_git_url,
    validate_targets,
)
from ..findings_mgmt import STATUSES, open_counts
from .. import hostscan
from ..settings_store import load as load_setting
from ..summary import scan_brief

router = APIRouter(prefix="/api", tags=["scans"], dependencies=[Depends(require_user)])

CHECKS = {
    "code": "Code and Spring config flaws (Semgrep + built-in)",
    "deps": "Vulnerable dependencies (Trivy)",
    "secrets": "Hardcoded secrets (Gitleaks, incl. Git history)",
    "iac": "Docker and Terraform files (Trivy config)",
    "sonar": "Code quality with SonarQube: bugs, code smells, duplication (adds a few minutes)",
    "web": "Web security checks: headers, TLS, cookies, CORS, exposed files",
    "nuclei": "Known vulnerabilities and misconfigurations (Nuclei templates)",
    "image": "OS and library vulnerabilities, embedded secrets and image misconfigurations (Trivy image)",
    "tls": "TLS protocols and cipher suites (nmap ssl-enum-ciphers)",
    "ports": "Open ports and exposed services: ~1,300 TCP ports incl. databases, Redis, Docker, Kubernetes (nmap). Skipped behind a CDN",
    "zap": "OWASP ZAP: crawl + passive scan, imports Swagger/OpenAPI automatically",
    "zap_active": "OWASP ZAP active scan: sends attack payloads (SQL injection, XSS, path traversal...). "
                  "Staging only; can create data or trigger alerts",
    "authz": "Access control: compare no login / user A / user B (needs authentication below)",
    "host_ports": "Open ports and services: ~1,300 TCP ports incl. databases, remote access, Docker, Kubernetes (nmap)",
    "host_tls": "TLS protocols and cipher suites on every TLS port found (nmap)",
    "host_nuclei": "Known vulnerabilities and misconfigurations in network services (Nuclei network templates)",
    "openvas": "Full network vulnerability scan: missing patches and known CVEs on all TCP ports (OpenVAS, "
               "can take 30-90 minutes per server)",
    "ai": "AI review (Claude)",
}
DEFAULT_CHECKS = {"code": True, "deps": True, "secrets": True, "iac": True, "sonar": False,
                  "web": True, "nuclei": True, "image": True, "tls": True, "ports": False, "zap": True, "zap_active": False, "authz": True, "ai": False,
                  "host_ports": True, "host_tls": True, "host_nuclei": True, "openvas": True}
CODE_SOURCES = ["git", "zip"]
# Which inputs each check applies to.
CHECK_SOURCES = {"code": CODE_SOURCES, "deps": CODE_SOURCES, "secrets": CODE_SOURCES, "iac": CODE_SOURCES,
                 "sonar": CODE_SOURCES,
                 "ai": CODE_SOURCES, "web": ["url"], "nuclei": ["url"], "zap": ["url"], "zap_active": ["url"], "tls": ["url"], "ports": ["url"], "image": ["image"],
                 "authz": ["url"], "host_ports": ["host"], "host_tls": ["host"], "host_nuclei": ["host"],
                 "openvas": ["host"]}


@router.get("/meta")
def meta(db: Session = Depends(get_db)):
    from ..models import AppSetting
    s = get_settings()
    ticketing = db.get(AppSetting, "ticketing")
    return {
        "ticketing": (ticketing.value or {}).get("provider", "none") if ticketing else "none",
        "checks": [{"key": k, "label": v, "sources": CHECK_SOURCES[k],
                    "default": DEFAULT_CHECKS[k] and (k != "openvas" or s.openvas_enabled)}
                   for k, v in CHECKS.items()],
        "ai_available": s.ai_enabled,
        "ai_model": s.anthropic_model if s.ai_enabled else None,
        "ai_unavailable_reason": None if s.ai_enabled else "ANTHROPIC_API_KEY is not set on the server.",
        "max_upload_mb": s.max_upload_mb,
        "sonar_available": s.sonar_enabled,
        "sonar_unavailable_reason": None if s.sonar_enabled else "SonarQube is not set up on this server (SONAR_URL).",
        "openvas_available": s.openvas_enabled,
        "openvas_unavailable_reason": None if s.openvas_enabled else
        "OpenVAS is not set up on this server (add 'openvas' to COMPOSE_PROFILES).",
        "host_private_ranges": (load_setting(db, "host_scan")[0] or {}).get("private_ranges") or [],
        "host_max_addresses": hostscan.MAX_ADDRESSES,
    }


def _parse_checks(raw: str | None, source_type: str) -> tuple[dict, list[str]]:
    notes = []
    try:
        data = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        raise HTTPException(400, "Invalid checks value")
    if not isinstance(data, dict):
        raise HTTPException(400, "Invalid checks value")
    checks = {k: bool(data.get(k, DEFAULT_CHECKS[k])) for k in CHECKS if source_type in CHECK_SOURCES[k]}
    if checks.get("ai") and not get_settings().ai_enabled:
        checks["ai"] = False
        notes.append("AI review was requested but is disabled: ANTHROPIC_API_KEY is not set.")
    if checks.get("openvas") and not get_settings().openvas_enabled:
        checks["openvas"] = False
        if data.get("openvas"):  # explicitly asked for, not just the default
            notes.append("OpenVAS was requested but is not set up on this server.")
    if checks.get("sonar") and not get_settings().sonar_enabled:
        checks["sonar"] = False
        notes.append("SonarQube was requested but is not set up on this server (SONAR_URL is empty).")
    if not any(checks.values()):
        raise HTTPException(400, "Switch on at least one check.")
    return checks, notes


def _get_or_create_project(db: Session, source_type: str, source: str, name: str) -> Project:
    p = db.scalar(select(Project).where(Project.source_type == source_type, Project.source == source))
    if not p:
        p = Project(name=name[:255], source_type=source_type, source=source[:1000])
        db.add(p)
        db.flush()
    return p


def _safe_zip_name(filename: str | None) -> str:
    base = os.path.basename((filename or "upload.zip").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)[:200] or "upload.zip"
    return base


@router.post("/scans")
async def create_scan(
    request: Request,
    source_type: str = Form(...),
    repo_url: str | None = Form(None),
    branch: str | None = Form(None),
    token: str | None = Form(None),
    http_token_ok: str | None = Form(None),
    target_urls: str | None = Form(None),
    authorized: str | None = Form(None),
    auth_a: str | None = Form(None),
    auth_b: str | None = Form(None),
    endpoints: str | None = Form(None),
    spec_url: str | None = Form(None),
    login_url: str | None = Form(None),
    login_type: str | None = Form(None),
    login_user_a: str | None = Form(None),
    login_pass_a: str | None = Form(None),
    login_user_b: str | None = Form(None),
    login_pass_b: str | None = Form(None),
    login_user_field: str | None = Form(None),
    login_pass_field: str | None = Form(None),
    login_check_url: str | None = Form(None),
    image_ref: str | None = Form(None),
    target_hosts: str | None = Form(None),
    full_ports: str | None = Form(None),
    registry_user: str | None = Form(None),
    registry_password: str | None = Form(None),
    checks: str | None = Form(None),
    file: UploadFile | None = File(None),

    db: Session = Depends(get_db),
    user: CurrentUser = Depends(require_role("analyst")),
):
    s = get_settings()
    ip = client_ip(request)

    def created(scan: Scan, project: Project) -> dict:
        audit(user.username, "scan_created", f"scan {scan.id}: {project.name}"[:300],
              {"source_type": project.source_type, "checks": [k for k, v in (scan.checks or {}).items() if v]},
              ip, db=db)
        return {"id": scan.id, "project_id": project.id}
    if source_type not in ("git", "zip", "url", "image", "host"):
        raise HTTPException(400, "source_type must be 'git', 'zip', 'url', 'image' or 'host'")
    check_cfg, notes = _parse_checks(checks, source_type)

    if source_type == "host":
        if (authorized or "").lower() not in ("true", "1", "yes", "on"):
            raise HTTPException(400, "Confirm that you own these servers or have permission to test them.")
        ranges = (load_setting(db, "host_scan")[0] or {}).get("private_ranges") or []
        try:
            entries = hostscan.parse_targets(target_hosts)
            addrs = await run_in_threadpool(hostscan.resolve_targets, entries, ranges, hostscan.own_networks())
        except (ValidationError, ValueError) as e:
            raise HTTPException(400, str(e) or "Invalid target")
        source = "\n".join(entries)
        if len(source) > 1000:
            raise HTTPException(400, "The target list is too long (1000 characters max).")
        project = _get_or_create_project(db, "host", source, hostscan.project_name(entries))
        notes.append("The operator confirmed being authorised to test these servers.")
        priv = [a["ip"] for a in addrs if a["private"]]
        if priv:
            notes.append(f"{len(priv)} private address(es) allowed by the admin's Server scan ranges.")
        host_opts = {"addresses": len(addrs)}
        if (full_ports or "").lower() in ("1", "true", "yes", "on") and check_cfg.get("host_ports"):
            host_opts["full_ports"] = True
            notes.append("Full port scan: all 65,535 TCP ports (slower).")
        scan = Scan(project_id=project.id, checks=check_cfg, notes=notes, status="queued",
                    options=host_opts)
        db.add(scan)
        db.commit()
        return created(scan, project)

    if source_type == "image":
        try:
            info = parse_image_ref(image_ref or "")
            await run_in_threadpool(assert_public_registry, info)
        except (ValidationError, ValueError) as e:
            raise HTTPException(400, str(e) or "Invalid image reference")
        user_, pass_ = (registry_user or "").strip(), (registry_password or "").strip()
        if bool(user_) != bool(pass_):
            raise HTTPException(400, "Enter both the registry username and password/token, or neither.")
        if len(user_) > 200 or len(pass_) > 4000:
            raise HTTPException(400, "Registry credentials are too long.")
        creds_enc = None
        if user_:
            try:
                creds_enc = encrypt_token(json.dumps({"u": user_, "p": pass_}))
            except RuntimeError:
                raise HTTPException(500, "Server is missing TOKEN_ENCRYPTION_KEY; cannot accept credentials.")
            notes.append("Registry login provided (never stored after the scan).")
        project = _get_or_create_project(db, "image", info["ref"], info["ref"])
        scan = Scan(project_id=project.id, checks=check_cfg, notes=notes, status="queued",
                    git_token_enc=creds_enc, branch=info["tag"] or None)
        db.add(scan)
        db.commit()
        return created(scan, project)

    if source_type == "url":
        if (authorized or "").lower() not in ("true", "1", "yes", "on"):
            raise HTTPException(400, "Confirm that you own these targets or have permission to test them.")
        try:
            urls = validate_targets(target_urls)
            for u in urls:
                await run_in_threadpool(assert_public_target, u)
            headers_a = parse_auth_headers(auth_a)
            headers_b = parse_auth_headers(auth_b)
            eps = validate_endpoints(endpoints, urls)
            specs = validate_endpoints(spec_url, urls)[:3]
            login = parse_login(urls, login_url, login_type, login_user_a, login_pass_a, login_user_b,
                                login_pass_b, login_user_field, login_pass_field, login_check_url)
        except (ValidationError, ValueError) as e:
            raise HTTPException(400, str(e) or "Invalid URL")
        if headers_b and not headers_a:
            raise HTTPException(400, "Enter user A's authentication before user B's.")
        if login and (headers_a or headers_b):
            raise HTTPException(400, "Use either the username/password login or pasted headers, not both.")
        has_a = bool(headers_a or login)
        has_b = bool(headers_b or (login and login["b"]))
        source = "\n".join(urls)
        if len(source) > 1000:
            raise HTTPException(400, "The URLs are too long in total (1000 characters max).")
        if check_cfg.get("authz") and not has_a:
            check_cfg["authz"] = False
            notes.append("Access control check skipped: it needs user A's authentication headers.")
            if not any(check_cfg.values()):
                raise HTTPException(400, "Switch on at least one check.")
        creds_enc = None
        if has_a:
            try:
                creds_enc = encrypt_token(json.dumps({"a": headers_a, "b": headers_b, "login": login}))
            except RuntimeError:
                raise HTTPException(500, "Server is missing TOKEN_ENCRYPTION_KEY; cannot accept credentials.")
        project = _get_or_create_project(db, "url", source, target_project_name(urls))
        notes.append("The operator confirmed being authorised to test these targets.")
        if headers_a:
            notes.append("Authenticated scan as user A" + (" with user B for comparison" if headers_b else "")
                         + f" (header names: {', '.join(headers_a)}; values are never stored).")
        elif login:
            notes.append("Authenticated scan with a username/password login at " + login["cfg"]["url"]
                         + " as user A" + (" and user B" if login["b"] else "")
                         + " (credentials are encrypted while queued and deleted when the scan starts).")
        if check_cfg.get("zap_active"):
            check_cfg["zap"] = True  # the active scan needs ZAP's crawl first
            notes.append("ZAP active scan requested: attack payloads are sent to the targets.")
        options = {"endpoints": eps, "specs": specs, "auth_a": has_a, "auth_b": has_b,
                   "login": login["cfg"]["url"] if login else None}
        scan = Scan(project_id=project.id, checks=check_cfg, notes=notes, status="queued",
                    git_token_enc=creds_enc, options=options)
        db.add(scan)
        db.commit()
        return created(scan, project)

    if source_type == "git":
        try:
            url = validate_git_url(repo_url or "")
            await run_in_threadpool(assert_public_host, url)
            br = validate_branch(branch)
        except (ValidationError, ValueError) as e:
            raise HTTPException(400, str(e) or "Invalid Git URL")
        token_enc = None
        scan_options = {}
        if token and token.strip():
            if not git_url_allows_token(url):
                # Over http:// the token travels unencrypted: only with the user's explicit consent.
                if (http_token_ok or "").lower() not in ("1", "true", "yes", "on"):
                    raise HTTPException(400, "Over http:// the access token is sent unencrypted. Use the https:// "
                                             "URL, or confirm that the token may be sent over http://.")
                scan_options["http_token"] = True
            if len(token) > 1000:
                raise HTTPException(400, "Access token is too long")
            try:
                token_enc = encrypt_token(token.strip())
            except RuntimeError:
                raise HTTPException(500, "Server is missing TOKEN_ENCRYPTION_KEY; cannot accept tokens.")
        source = canonical_repo_source(url)
        project = _get_or_create_project(db, "git", source, project_name_from_url(url))
        scan = Scan(
            project_id=project.id, branch=br, checks=check_cfg, notes=notes,
            git_token_enc=token_enc, status="queued", options=scan_options,
        )
        db.add(scan)
        db.commit()
        return created(scan, project)

    if source_type == "zip":
        if file is None:
            raise HTTPException(400, "Choose a .zip file to upload.")
        name = _safe_zip_name(file.filename)
        if not name.lower().endswith(".zip"):
            raise HTTPException(400, "Only .zip uploads are supported.")
        upload_dir = os.path.join(s.data_dir, "uploads")
        os.makedirs(upload_dir, exist_ok=True)
        dest = os.path.join(upload_dir, f"{uuid.uuid4().hex}.zip")
        limit = s.max_upload_mb * 1024 * 1024
        written = 0
        try:
            with open(dest, "wb") as out:
                while chunk := await file.read(1024 * 1024):
                    written += len(chunk)
                    if written > limit:
                        raise HTTPException(413, f"Upload is larger than {s.max_upload_mb} MB.")
                    out.write(chunk)
            if not zipfile.is_zipfile(dest):
                raise HTTPException(400, "The file is not a valid zip archive.")
        except BaseException:
            if os.path.exists(dest):
                os.remove(dest)
            raise
        stem = name[:-4] or "upload"
        project = _get_or_create_project(db, "zip", name, stem)
        scan = Scan(project_id=project.id, checks=check_cfg, notes=notes, upload_path=dest, status="queued")
        db.add(scan)
        db.commit()
        return created(scan, project)

    raise HTTPException(400, "source_type must be 'git', 'zip', 'url' or 'image'")


def _report_meta(scan: Scan) -> dict:
    """Stored report metadata, with top actions whose findings were all triaged away since dropped."""
    from ..top_actions import current_actions
    meta = dict(scan.meta or {})
    if meta.get("top_actions"):
        meta["top_actions"] = current_actions(meta["top_actions"],
                                              {f.fingerprint: f.status for f in scan.findings if f.fingerprint})
    return meta


def _scan_detail(scan: Scan) -> dict:
    data = scan_brief(scan)
    data.update(
        project={"id": scan.project.id, "name": scan.project.name,
                 "source_type": scan.project.source_type, "source": scan.project.source},
        checks=scan.checks,
        steps=scan.steps,
        languages=scan.languages,
        frameworks=scan.frameworks,
        notes=scan.notes,
        error=scan.error,
        ai_summary=scan.ai_summary,
        diff=scan.diff or {},
        meta=_report_meta(scan),
        options=scan.options or {},
        scope=scan_scope(scan.project.source_type, scan.checks, scan.options),
        statuses=STATUSES,
        suppressed={k: sum(1 for f in scan.findings if f.status == k)
                    for k in ("false_positive", "accepted_risk", "fixed")},
    )
    return data


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return _scan_detail(scan)


def finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "severity": f.severity, "title": f.title, "file_path": f.file_path,
        "line": f.line, "snippet": f.snippet, "description": f.description,
        "exploitation": f.exploitation, "recommendation": f.recommendation, "cwe": f.cwe,
        "owasp": f.owasp, "scanners": f.scanners, "rule_id": f.rule_id, "check": f.check,
        "ai_verdict": f.ai_verdict, "ai_notes": f.ai_notes,
        "fingerprint": f.fingerprint, "status": f.status or "open", "status_note": f.status_note,
        "status_updated_at": f.status_updated_at, "is_new": f.is_new,
        "cvss_score": f.cvss_score, "cvss_vector": f.cvss_vector, "cvss_source": f.cvss_source,
        "ticket_key": f.ticket_key, "ticket_url": f.ticket_url,
        "locations": f.locations or [],
    }


@router.get("/scans/{scan_id}/findings")
def get_findings(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    from ..normalize import sort_key

    items = [finding_dict(f) for f in scan.findings]
    items.sort(key=sort_key)
    return items


class FindingStatusIn(BaseModel):
    status: str
    note: str | None = Field(default=None, max_length=2000)


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: int, body: FindingStatusIn, request: Request, db: Session = Depends(get_db),
                   user: CurrentUser = Depends(require_role("analyst"))):
    if body.status not in STATUSES:
        raise HTTPException(400, f"status must be one of: {', '.join(STATUSES)}")
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    old = f.status
    f.status = body.status
    f.status_note = (body.note or "").strip() or None
    f.status_updated_at = datetime.now(timezone.utc)
    f.scan.counts = open_counts(f.scan.findings)
    db.commit()
    audit(user.username, "finding_status", f"finding {f.id} (scan {f.scan_id})",
          {"from": old, "to": body.status, "title": f.title[:200]}, client_ip(request))
    return finding_dict(f) | {"scan_counts": f.scan.counts}


def _sorted_findings(scan: Scan) -> list[dict]:
    from ..normalize import sort_key
    return sorted((finding_dict(f) for f in scan.findings), key=sort_key)


def _export_name(scan: Scan, ext: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", scan.project.name)[:80] or "project"
    return f"vapt-{name}-scan{scan.id}.{ext}"


def _completed_scan(db: Session, scan_id: int) -> Scan:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status != "completed":
        raise HTTPException(409, "Exports are available when the scan has completed.")
    return scan


@router.get("/scans/{scan_id}/export.csv")
def export_csv(scan_id: int, request: Request, db: Session = Depends(get_db),
               user: CurrentUser = Depends(require_user)):
    from ..exports import to_csv
    scan = _completed_scan(db, scan_id)
    audit(user.username, "export_csv", f"scan {scan.id}", ip=client_ip(request))
    return Response(content="﻿" + to_csv(_sorted_findings(scan)), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{_export_name(scan, "csv")}"',
                             "Cache-Control": "no-store"})


@router.get("/scans/{scan_id}/export.sarif")
def export_sarif(scan_id: int, request: Request, db: Session = Depends(get_db),
                 user: CurrentUser = Depends(require_user)):
    from ..exports import to_sarif
    scan = _completed_scan(db, scan_id)
    audit(user.username, "export_sarif", f"scan {scan.id}", ip=client_ip(request))
    body = json.dumps(to_sarif(_scan_detail(scan), _sorted_findings(scan)), indent=2, default=str)
    return Response(content=body, media_type="application/sarif+json",
                    headers={"Content-Disposition": f'attachment; filename="{_export_name(scan, "sarif")}"',
                             "Cache-Control": "no-store"})


@router.get("/scans/{scan_id}/report.pdf")
def get_report_pdf(scan_id: int, request: Request, db: Session = Depends(get_db),
                   user: CurrentUser = Depends(require_user)):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status != "completed":
        raise HTTPException(409, "The report is available when the scan has completed.")
    from ..normalize import sort_key
    from ..pdf_report import build_pdf

    items = sorted((finding_dict(f) for f in scan.findings), key=sort_key)
    pdf = build_pdf(_scan_detail(scan), items)
    audit(user.username, "export_pdf", f"scan {scan.id}", ip=client_ip(request))
    name = re.sub(r"[^A-Za-z0-9._-]", "_", scan.project.name)[:80] or "project"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="vapt-report-{name}-scan{scan.id}.pdf"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/scans/{scan_id}/sonar-report.zip")
def get_sonar_report(scan_id: int, request: Request, db: Session = Depends(get_db),
                     user: CurrentUser = Depends(require_user)):
    """SonarQube report files made by CNES Report (Word, Excel, CSV, Markdown) for a scan with the
    SonarQube check."""
    from fastapi.responses import FileResponse
    from ..sonar_files import report_path
    scan = _completed_scan(db, scan_id)
    path = report_path(scan.id)
    if not os.path.isfile(path):
        raise HTTPException(404, "No SonarQube report for this scan (the SonarQube check did not run or "
                                 "the report could not be created).")
    audit(user.username, "export_sonar_report", f"scan {scan.id}", ip=client_ip(request))
    name = re.sub(r"[^A-Za-z0-9._-]", "_", scan.project.name)[:80] or "project"
    return FileResponse(path, media_type="application/zip",
                        filename=f"sonarqube-report-{name}-scan{scan.id}.zip",
                        headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------- tickets


class BulkTicketsIn(BaseModel):
    min_severity: str = "High"


def _ticket_cfg(db: Session) -> tuple[dict, dict]:
    from ..settings_store import load
    from ..ticketing import DEFAULTS as TD
    cfg, secrets = load(db, "ticketing")
    cfg = {**TD, **cfg}
    if cfg["provider"] == "none":
        raise HTTPException(400, "No ticketing integration is configured (Settings → Ticketing).")
    return cfg, secrets


def _create_ticket(db: Session, f: Finding, cfg: dict, secrets: dict) -> None:
    from ..ticketing import app_url, create_issue, ticket_text
    title, body = ticket_text(finding_dict(f), f.scan.project.name, f.scan_id, app_url())
    f.ticket_key, f.ticket_url = create_issue(cfg, secrets, title, body)
    db.commit()


@router.post("/findings/{finding_id}/ticket")
async def create_ticket(finding_id: int, request: Request, db: Session = Depends(get_db),
                        user: CurrentUser = Depends(require_role("analyst"))):
    from ..ticketing import TicketError
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found")
    if f.ticket_url:
        return finding_dict(f)
    cfg, secrets = _ticket_cfg(db)
    try:
        await run_in_threadpool(_create_ticket, db, f, cfg, secrets)
    except (TicketError, ValidationError, OSError) as e:
        raise HTTPException(502, f"Could not create the ticket: {str(e)[:300]}")
    audit(user.username, "ticket_created", f"finding {f.id}", {"ticket": f.ticket_key, "provider": cfg["provider"]},
          client_ip(request))
    return finding_dict(f)


@router.post("/scans/{scan_id}/tickets")
async def create_tickets(scan_id: int, body: BulkTicketsIn, request: Request, db: Session = Depends(get_db),
                         user: CurrentUser = Depends(require_role("analyst"))):
    from ..findings_mgmt import SUPPRESSED
    from ..normalize import SEVERITY_ORDER
    from ..ticketing import TicketError
    scan = _completed_scan(db, scan_id)
    if body.min_severity not in SEVERITY_ORDER:
        raise HTTPException(400, "min_severity must be Critical, High, Medium or Low")
    cfg, secrets = _ticket_cfg(db)
    todo = [f for f in scan.findings if not f.ticket_url and f.status not in SUPPRESSED
            and SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[body.min_severity]][:50]
    created, errors = [], []
    for f in todo:
        try:
            await run_in_threadpool(_create_ticket, db, f, cfg, secrets)
            created.append(f.ticket_key)
        except (TicketError, ValidationError, OSError) as e:
            errors.append(str(e)[:200])
            break  # the same error would repeat for every finding
    if created:
        audit(user.username, "ticket_created", f"scan {scan.id}", {"count": len(created), "provider": cfg["provider"]},
              client_ip(request))
    return {"created": created, "errors": errors, "remaining": max(0, len(todo) - len(created))}


# ---------------------------------------------------------------- CI/CD quality gate


@router.get("/scans/{scan_id}/gate")
def quality_gate(scan_id: int, fail_on: str = "High", new_only: bool = False, db: Session = Depends(get_db)):
    """For CI pipelines: passed=false when an open finding at or above `fail_on` exists
    (only findings new since the previous scan when new_only=true)."""
    from ..findings_mgmt import SUPPRESSED
    from ..normalize import SEVERITY_ORDER
    from ..ticketing import app_url
    if fail_on not in SEVERITY_ORDER and fail_on != "none":
        raise HTTPException(400, "fail_on must be Critical, High, Medium, Low or none")
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status in ("queued", "running"):
        return {"scan_id": scan.id, "status": scan.status, "passed": None, "done": False}
    url = f"{app_url().rstrip('/')}/scans/{scan.id}/report" if app_url() else None
    if scan.status == "failed":
        return {"scan_id": scan.id, "status": "failed", "passed": False, "done": True, "error": scan.error,
                "report_url": url}
    blocking = [] if fail_on == "none" else [
        f for f in scan.findings if f.status not in SUPPRESSED and SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[fail_on]
        and (f.is_new or not new_only)]
    return {
        "scan_id": scan.id, "status": "completed", "done": True, "passed": not blocking,
        "fail_on": fail_on, "new_only": new_only, "counts": scan.counts, "blocking": len(blocking),
        "blocking_findings": [{"severity": f.severity, "title": f.title, "location": f.file_path
                               + (f":{f.line}" if f.line else "")} for f in sorted(
                                   blocking, key=lambda f: SEVERITY_ORDER[f.severity])[:20]],
        "report_url": url,
    }


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, request: Request, db: Session = Depends(get_db),
                user: CurrentUser = Depends(require_role("admin"))):
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status == "running":
        raise HTTPException(409, "The scan is running; delete it when it has finished.")
    if scan.upload_path and os.path.exists(scan.upload_path):
        os.remove(scan.upload_path)
    from ..sonar_files import remove_report
    remove_report(scan.id)
    project = scan.project
    db.delete(scan)
    db.commit()
    audit(user.username, "scan_deleted", f"scan {scan_id}: {project.name}", ip=client_ip(request))
    return {"deleted": scan_id, "project_id": project.id}
