#!/usr/bin/env python3
"""Fail-closed mcp-authscan runner for the pre-deployment CI workflow.

Runs mcp-authscan against the configured target and decides whether the scan
produced a usable schema-3 report. Scanner exit codes (mcp-authscan 1.1.x):

  0  completed, no finding at or above --fail-on
  1  completed, finding at or above --fail-on          -> usable (findings are judged by explain-authscan)
  2  usage error                                       -> fail
  3  target unreachable                                -> fail
  4  internal scan error                               -> fail
  5  completed but incomplete (zero testable probes,
     halted discovery, or NOT_OBSERVED probes present) -> usable only if the report says completed
  6  scope enforcement refusal                         -> fail

A missing, unparsable, non-schema-3, or not-completed report always fails.
All configuration comes from environment variables (never interpolated into shell):

  TARGET_URL, ALLOWED_HOST, SCAN_CONTACT, SCAN_AUTHORIZED_BY, SCAN_AUTH_BASIS,
  AUTHSCAN_BIN (default mcp-authscan), REPORT_PATH, EVIDENCE_DIR, STATUS_PATH
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
USABLE_EXITS = {0, 1, 5}


def write_status(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    target = os.environ.get("TARGET_URL", "").strip()
    allowed_host = os.environ.get("ALLOWED_HOST", "").strip().lower()
    report = Path(os.environ.get("REPORT_PATH", "current_authscan.json"))
    evidence = Path(os.environ.get("EVIDENCE_DIR", str(report.parent / "evidence")))
    status_path = Path(os.environ.get("STATUS_PATH", str(report.parent / "scan_status.json")))
    scanner = os.environ.get("AUTHSCAN_BIN", "mcp-authscan")
    status: dict = {"target": target, "report": str(report)}

    def fail(reason: str) -> int:
        status["usable"] = False
        status["reason"] = reason
        write_status(status_path, status)
        print(f"mcp-authscan gate: FAIL: {reason}", file=sys.stderr)
        return 2

    host = (urlparse(target).hostname or "").lower()
    if not host:
        return fail("TARGET_URL is empty or has no hostname")
    if host not in LOOPBACK_HOSTS and host != allowed_host:
        return fail(f"target host {host!r} is neither loopback nor the explicitly authorized host")

    cmd = [
        scanner, target, "--json", "--output", str(report),
        "--evidence-dir", str(evidence),
        "--contact", os.environ.get("SCAN_CONTACT", "ci@example.com"),
        "--authorized-by", os.environ.get("SCAN_AUTHORIZED_BY", "VATA CI"),
        "--auth-basis", os.environ.get("SCAN_AUTH_BASIS", "local loopback CI test server"),
    ]
    if host in LOOPBACK_HOSTS:
        cmd.append("--allow-private")
    elif allowed_host:
        cmd.extend(["--allow-private-host", allowed_host])
    evidence.mkdir(parents=True, exist_ok=True)
    if report.exists():
        report.unlink()
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        return fail(f"could not execute scanner {scanner!r}: {exc}")
    rc = proc.returncode
    status["scanner_exit"] = rc
    status["scanner_stderr_tail"] = proc.stderr.strip().splitlines()[-5:]

    if rc not in USABLE_EXITS:
        return fail(f"scanner exited {rc} (scanner error, refusal, or unreachable target)")
    if not report.is_file() or report.stat().st_size == 0:
        return fail(f"scanner exited {rc} but wrote no report")
    try:
        doc = json.loads(report.read_text(encoding="utf-8"))
    except ValueError:
        return fail("scanner report is not valid JSON")
    if not isinstance(doc, dict):
        return fail("scanner report is not a JSON object")
    status["schema_version"] = doc.get("schema_version")
    status["report_status"] = doc.get("status")
    status["report_exit_code"] = doc.get("exit_code")
    status["exit_condition"] = doc.get("exit_condition")
    status["findings_count"] = doc.get("findings_count")
    if doc.get("schema_version") != 3:
        return fail(f"scanner report schema_version is {doc.get('schema_version')!r}, expected 3")
    if doc.get("status") != "completed" or doc.get("completed") is not True:
        return fail(f"scanner report status is {doc.get('status')!r}, not completed")
    if not isinstance(doc.get("findings"), list):
        return fail("scanner report has no findings list")
    if doc.get("exit_code") != rc:
        return fail(f"scanner report exit_code {doc.get('exit_code')!r} disagrees with process exit {rc}")
    status["usable"] = True
    status["assessment_incomplete"] = rc == 5
    write_status(status_path, status)
    print(f"mcp-authscan gate: usable report (scanner exit {rc}, condition {doc.get('exit_condition')}, findings {doc.get('findings_count')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
