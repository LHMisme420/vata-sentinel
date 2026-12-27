#!/usr/bin/env python3
"""Fail-closed mcp-authscan runner for the pre-deployment CI workflow.

Supports two modes controlled by SCAN_MODE:
  - static: scans a local repository/directory path (TARGET_PATH, default ".")
            using mcp-authscan's local static source scanner.
  - live:   scans a loopback or explicitly authorized MCP endpoint URL
            (TARGET_URL, optional ALLOWED_HOST) with --allow-private /
            --allow-private-host.

When SCAN_MODE is unset, defaults to "live" if TARGET_URL is non-empty,
otherwise "static".

Scanner exit codes (mcp-authscan 1.1.x):
  0  completed, no finding at or above --fail-on
  1  completed, finding at or above --fail-on          -> usable (findings are judged by explain-authscan)
  2  usage error                                       -> fail
  3  target unreachable / no scannable files           -> fail
  4  internal scan error                               -> fail
  5  completed but incomplete (zero testable probes,
     halted discovery, or NOT_OBSERVED probes present) -> usable only if the report says completed
  6  scope enforcement refusal                         -> fail

A missing, unparsable, non-schema-3, or not-completed report always fails.
All configuration comes from environment variables (never interpolated into shell):

  SCAN_MODE, TARGET_PATH, SCAN_EXCLUDES, TARGET_URL, ALLOWED_HOST,
  SCAN_CONTACT, SCAN_AUTHORIZED_BY, SCAN_AUTH_BASIS, AUTHSCAN_BIN,
  REPORT_PATH, EVIDENCE_DIR, STATUS_PATH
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
DEFAULT_STATIC_EXCLUDES = (".git", "tests/fixtures")


def resolve_scanner() -> tuple[str, str]:
    """Choose the mcp-authscan executable and say where the choice came from.

    An explicit AUTHSCAN_BIN always wins. Otherwise prefer an mcp-authscan
    installed next to the running interpreter (the environment the CI job
    installed), so an older mcp-authscan earlier on PATH cannot silently
    replace it. Fall back to PATH only when the interpreter directory has none.
    """
    explicit = os.environ.get("AUTHSCAN_BIN", "").strip()
    if explicit:
        return explicit, "AUTHSCAN_BIN"
    sibling = Path(sys.executable).parent / "mcp-authscan"
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return str(sibling), "interpreter_dir"
    return "mcp-authscan", "PATH"


def write_status(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    target_url = os.environ.get("TARGET_URL", "").strip()
    target_path_env = os.environ.get("TARGET_PATH", "").strip()
    mode = os.environ.get("SCAN_MODE", "").strip().lower()
    if not mode:
        mode = "live" if target_url else "static"

    allowed_host = os.environ.get("ALLOWED_HOST", "").strip().lower()
    report = Path(os.environ.get("REPORT_PATH", "current_authscan.json"))
    evidence = Path(os.environ.get("EVIDENCE_DIR", str(report.parent / "evidence")))
    status_path = Path(os.environ.get("STATUS_PATH", str(report.parent / "scan_status.json")))
    scanner, scanner_source = resolve_scanner()
    status: dict = {"scan_mode": mode, "report": str(report),
                   "scanner": scanner, "scanner_source": scanner_source}

    def fail(reason: str) -> int:
        status["usable"] = False
        status["reason"] = reason
        write_status(status_path, status)
        print(f"mcp-authscan gate: FAIL: {reason}", file=sys.stderr)
        return 2

    if mode not in {"static", "live"}:
        return fail(f"unsupported SCAN_MODE {mode!r}; expected 'static' or 'live'")

    if mode == "static":
        scan_dir = Path(target_path_env or ".").resolve()
        status["target"] = str(scan_dir)
        if not scan_dir.is_dir():
            return fail(f"TARGET_PATH {str(scan_dir)!r} does not exist or is not a directory")
        excludes_raw = os.environ.get("SCAN_EXCLUDES", ",".join(DEFAULT_STATIC_EXCLUDES))
        excludes = [x.strip() for x in excludes_raw.split(",") if x.strip()]
        cmd = [
            scanner, str(scan_dir), "--json", "--output", str(report),
            "--evidence-dir", str(evidence),
            "--contact", os.environ.get("SCAN_CONTACT", "ci@example.com"),
            "--authorized-by", os.environ.get("SCAN_AUTHORIZED_BY", "VATA CI"),
            "--auth-basis", os.environ.get("SCAN_AUTH_BASIS", "local repository static scan"),
        ]
        for ex in excludes:
            cmd.extend(["--exclude", ex])
    else:
        status["target"] = target_url
        host = (urlparse(target_url).hostname or "").lower()
        if not host:
            return fail("TARGET_URL is empty or has no hostname")
        if host not in LOOPBACK_HOSTS and host != allowed_host:
            return fail(f"target host {host!r} is neither loopback nor the explicitly authorized host")
        cmd = [
            scanner, target_url, "--json", "--output", str(report),
            "--evidence-dir", str(evidence),
            "--contact", os.environ.get("SCAN_CONTACT", "ci@example.com"),
            "--authorized-by", os.environ.get("SCAN_AUTHORIZED_BY", "VATA CI"),
            "--auth-basis", os.environ.get("SCAN_AUTH_BASIS", "authorized pre-deployment CI scan"),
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
    print(f"mcp-authscan gate ({mode}): usable report (scanner exit {rc}, condition {doc.get('exit_condition')}, findings {doc.get('findings_count')})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
