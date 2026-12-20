"""What a scan covered and what it cannot cover: shown in the web report and the PDF.

A report is a snapshot. Stating the scope plainly keeps it honest and avoids readers taking
"no findings" as "nothing can ever go wrong here"."""
from __future__ import annotations

SNAPSHOT = ("Results describe the target at the time of the scan. Changes made afterwards (new code, new "
            "services, firewall or configuration changes) are not covered: use a scheduled re-scan to catch them.")


def scan_scope(source_type: str, checks: dict | None, options: dict | None) -> list[str]:
    checks = {k: v for k, v in (checks or {}).items() if v}
    options = options or {}
    out: list[str] = []
    if source_type == "host":
        ports = "all 65,535 TCP ports" if options.get("full_ports") else "about 1,300 common TCP ports"
        if checks.get("host_ports"):
            out.append(f"Network scan from this scanner's address over the internet: {ports} on each listed "
                       "address. UDP services are not scanned.")
            out.append("Only ports with a running service can be tested. Ports that the firewall lets through but "
                       "where nothing is running yet are reported separately as \"allowed through the firewall\": "
                       "anything started on them later is exposed straight away.")
            out.append("Ports that the firewall allows only from specific source IPs look closed to this scanner "
                       "and are not tested. Firewall rules themselves (Azure NSG, AWS security groups) are not read.")
        if not options.get("full_ports") and checks.get("host_ports"):
            out.append("Services on uncommon ports outside the common list are not found: run a full port scan "
                       "for complete coverage.")
        if not checks.get("openvas"):
            out.append("No authenticated or OpenVAS patch-level checks were run: missing OS patches are only "
                       "found where a service version reveals them.")
        out.append("Brute-force, denial-of-service and exploitation attempts are excluded.")
    elif source_type in ("git", "zip"):
        what = "the repository at the scanned commit" if source_type == "git" else "the uploaded archive"
        out.append(f"Static analysis of {what}: source code, dependencies, secrets and infrastructure files. "
                   "The running application, its servers and their configuration are not tested.")
        if source_type == "zip":
            out.append("A zip upload has no Git history, so secrets removed in earlier commits are not checked.")
    elif source_type == "url":
        out.append("Dynamic test of the website as reachable from this scanner at scan time. Pages behind a login "
                   "are covered only when login details were given.")
        out.append("Brute-force and denial-of-service tests are excluded; the source code and the server's other "
                   "ports are not tested (use a code scan and a Server / IP scan for those).")
    elif source_type == "image":
        out.append("Analysis of the container image that was scanned (operating-system packages, libraries, "
                   "configuration). Containers running elsewhere from other tags or digests are not covered.")
    out.append(SNAPSHOT)
    return out
