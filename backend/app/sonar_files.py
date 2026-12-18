"""Where the SonarQube report zip (CNES Report: Word, Excel, CSV, Markdown) of a scan is stored.

The worker writes it to the shared uploads volume; the API serves it and removes it with the scan.
"""
import os

from .config import get_settings


def report_dir() -> str:
    return os.path.join(get_settings().data_dir, "uploads", "sonar-reports")


def report_path(scan_id: int) -> str:
    return os.path.join(report_dir(), f"scan-{int(scan_id)}.zip")


def remove_report(scan_id: int) -> None:
    try:
        os.remove(report_path(scan_id))
    except FileNotFoundError:
        pass
