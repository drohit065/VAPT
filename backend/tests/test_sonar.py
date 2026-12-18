"""Optional SonarQube check: result grouping, finding merge, masking, settings files and PDF appendix."""
import os
from datetime import datetime, timezone

from app.pdf_report import build_pdf
from app.worker import sonar

KEY = "vapt-scan-9-abc123"


def _issue(rule, typ, line=10, path="src/A.java", sev="MAJOR", msg="Fix this.", impacts=None):
    return {"rule": rule, "type": typ, "component": f"{KEY}:{path}", "line": line, "severity": sev,
            "message": msg, "impacts": impacts or []}


def test_group_issues_counts_orders_and_limits_locations():
    issues = [_issue("java:S100", "CODE_SMELL", line=i, sev="MINOR") for i in range(1, 30)]
    issues += [_issue("java:S2259", "BUG", sev="MAJOR"), _issue("java:S2259", "BUG", sev="BLOCKER", line=11)]
    groups = sonar.group_issues(issues, {"java:S100": {"name": "Method names", "langName": "Java"}}, KEY)
    assert [g["rule"] for g in groups] == ["java:S2259", "java:S100"]        # bugs first
    bug, smell = groups
    assert bug["count"] == 2 and bug["severity"] == "BLOCKER"                  # highest severity wins
    assert smell["count"] == 29 and len(smell["locations"]) == sonar.MAX_LOCATIONS
    assert smell["locations"][0] == "src/A.java:1" and smell["name"] == "Method names"


def test_new_impacts_severity_is_used():
    it = _issue("java:S1", "BUG", sev=None, impacts=[{"softwareQuality": "RELIABILITY", "severity": "HIGH"}])
    assert sonar._sev(it) == "HIGH"
    assert sonar._sev({"impacts": []}) == "INFO"


def test_long_literals_in_messages_are_shortened():
    msg = 'Define a constant instead of duplicating this literal "SuperSecretPassw0rd!" 3 times.'
    out = sonar.safe_message(msg)
    assert "SuperSecretPassw0rd" not in out and '"SuperS…"' in out
    assert sonar.safe_message('Rename "abc".') == 'Rename "abc".'


def test_vulnerabilities_become_findings_unless_already_reported_or_secrets(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.java").write_text("\n".join(f"line {i}" for i in range(1, 60)))
    existing = [{"file_path": "src/A.java", "line": 21, "scanners": ["semgrep"], "check": "code"}]
    issues = [
        _issue("java:S5542", "VULNERABILITY", line=20, sev="CRITICAL"),        # 1 line from existing -> merged
        _issue("java:S4790", "VULNERABILITY", line=40, sev="CRITICAL"),        # new finding
        _issue("secrets:S6290", "VULNERABILITY", line=5, sev="BLOCKER"),       # secrets check covers it
        _issue("java:S100", "CODE_SMELL", line=50),                            # quality only
    ]
    found, merged = sonar.vulnerability_findings(issues, {"java:S4790": {"name": "Weak hashing"}}, KEY,
                                                 str(tmp_path), existing)
    assert merged == 1 and existing[0]["scanners"] == ["semgrep", "sonarqube"]
    assert len(found) == 1
    f = found[0]
    assert f["title"] == "Weak hashing" and f["severity"] == "High" and f["line"] == 40
    assert f["scanners"] == ["sonarqube"] and f["check"] == "code" and "line 40" in f["snippet"]


def test_settings_files_in_scanned_code_are_removed(tmp_path):
    (tmp_path / "sonar-project.properties").write_text("sonar.exclusions=**/*")
    (tmp_path / "mod").mkdir()
    (tmp_path / "mod" / ".sonarcloud.properties").write_text("x")
    (tmp_path / "keep.properties").write_text("x")
    removed = sonar.neutralize_project_files(str(tmp_path))
    assert sorted(removed) == [os.path.join("mod", ".sonarcloud.properties"), "sonar-project.properties"]
    assert (tmp_path / "keep.properties").exists()


def test_redact_masks_known_secret_values():
    res = {"rules": [{"message": 'Duplicated literal "hunter2!" found'}], "hotspots": {"groups": []}}
    sonar.redact(res, {"hunter2!": "hu****"})
    assert res["rules"][0]["message"] == 'Duplicated literal "hu****" found'


def test_profile_tier_defaults_to_comprehensive(monkeypatch):
    monkeypatch.delenv("SONAR_PROFILE", raising=False)
    assert sonar.profile_tier() == "comprehensive"
    monkeypatch.setenv("SONAR_PROFILE", "Core")
    assert sonar.profile_tier() == "core"
    monkeypatch.setenv("SONAR_PROFILE", "bogus")
    assert sonar.profile_tier() == "comprehensive"


def test_pdf_includes_code_quality_appendix():
    sonar_meta = {"profile": "Sonar way comprehensive", "server_version": "26.12",
                  "measures": {"bugs": "3", "reliability_rating": "4.0", "sqale_index": "600", "ncloc": "1200",
                               "duplicated_lines_density": "2.9"},
                  "counts": {"BUG": 3, "CODE_SMELL": 40}, "total": 43, "truncated": False,
                  "rules": [{"rule": "java:S100", "name": "Method names <bad>", "type": "CODE_SMELL",
                             "severity": "MINOR", "count": 40, "message": "Rename", "locations": ["a.java:1"]}],
                  "hotspots": {"total": 1, "groups": [{"rule": "java:S2245", "probability": "MEDIUM", "count": 1,
                                                       "message": "PRNG", "locations": ["b.java:2"]}]}}
    scan = {"id": 1, "project": {"name": "demo", "source": "demo.zip"}, "branch": None, "commit_sha": None,
            "started_at": datetime.now(timezone.utc), "finished_at": datetime.now(timezone.utc), "languages": [],
            "frameworks": [], "counts": {}, "checks": {"sonar": True}, "notes": [], "ai_summary": None,
            "meta": {"sonar": sonar_meta}}
    pdf = build_pdf(scan, [])
    assert pdf.startswith(b"%PDF")


class _Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def test_cnes_report_is_zipped_for_download(tmp_path, monkeypatch):
    import zipfile
    from app import sonar_files
    monkeypatch.setattr(sonar_files, "report_dir", lambda: str(tmp_path / "reports"))
    seen = {}

    def fake_run(cmd, cwd, home, timeout, env=None):
        seen["cmd"] = cmd
        out = cmd[cmd.index("-o") + 1]
        os.makedirs(os.path.join(out, "conf"))
        for name in ("r-analysis-report.docx", "r-issues-report.xlsx", "r-issues-report.csv", "conf/q.xml"):
            open(os.path.join(out, name), "w").write("x")
        return _Proc()
    info = sonar.cnes_report("http://sq:9000", "tok", KEY, 41, str(tmp_path), str(tmp_path), lambda: 900, fake_run)
    assert seen["cmd"][seen["cmd"].index("-p") + 1] == KEY
    assert info["files"] == ["conf/q.xml", "r-analysis-report.docx", "r-issues-report.csv", "r-issues-report.xlsx"]
    path = sonar_files.report_path(41)
    assert path.endswith("scan-41.zip") and sorted(zipfile.ZipFile(path).namelist()) == info["files"]
    sonar_files.remove_report(41)
    assert not os.path.exists(path)
    sonar_files.remove_report(41)  # removing twice is fine


def test_cnes_report_failure_hides_the_token(tmp_path, monkeypatch):
    import pytest
    from app import sonar_files
    monkeypatch.setattr(sonar_files, "report_dir", lambda: str(tmp_path / "reports"))
    fail = lambda cmd, cwd, home, timeout, env=None: _Proc(1, "", "ERROR 401 for token tok-secret-123")
    with pytest.raises(sonar.SonarError) as e:
        sonar.cnes_report("http://sq:9000", "tok-secret-123", KEY, 42, str(tmp_path), str(tmp_path), lambda: 900, fail)
    assert "tok-secret-123" not in str(e.value) and "no files" in str(e.value)
