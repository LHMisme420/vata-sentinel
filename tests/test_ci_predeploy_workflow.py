from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from vata_sentinel.ci_explain import explain_authscan_diff
from vata_sentinel.cli import EXIT_OK, EXIT_VERDICT_ABSTAINED, main

ROOT = Path(__file__).resolve().parents[1]
FIX = Path(__file__).parent / "fixtures" / "ci_authscan"
WORKFLOW = ROOT / ".github" / "workflows" / "mcp-predeploy-authscan.yml"
SCAN_GATE = ROOT / "scripts" / "ci_predeploy_scan.py"
SERVER = ROOT / "scripts" / "ci_loopback_mcp_server.py"


def _load(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def _steps():
    """Split the workflow's job steps by '- name:' without a YAML dependency."""
    text = WORKFLOW.read_text(encoding="utf-8")
    body = text.split("    steps:\n", 1)[1]
    steps = []
    for chunk in body.split("\n      - name: ")[1:]:
        name, _, rest = chunk.partition("\n")
        steps.append({"name": name.strip(), "text": rest})
    return steps


def _run_of(step):
    lines = step["text"].splitlines()
    out, inside = [], False
    for line in lines:
        if line.strip() == "run: |":
            inside = True
            continue
        if inside:
            if line.strip() and not line.startswith("          "):
                break
            out.append(line)
    return "\n".join(out)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# --- parser against real schema-3 loopback output -------------------------------

def test_real_schema3_secure_loopback_report_passes():
    doc = _load("schema3_loopback_secure_exit5.json")
    assert doc["schema_version"] == 3 and doc["exit_code"] == 5
    diff = explain_authscan_diff(doc, min_severity="MEDIUM")
    assert diff["status"] == "PASS"
    assert diff["counts"]["current_total"] == 0


def test_real_schema3_insecure_loopback_report_is_flagged():
    doc = _load("schema3_loopback_insecure_exit1.json")
    assert doc["schema_version"] == 3 and doc["exit_code"] == 1
    diff = explain_authscan_diff(doc, min_severity="MEDIUM")
    assert diff["status"] == "REGRESSION_DETECTED"
    rules = {e["rule"] for e in diff["new_finding_explanations"]}
    assert "ZERO-AUTH" in rules
    assert diff["counts"]["new_blocking"] == 3


def test_real_schema3_insecure_against_secure_baseline_cli_exit(tmp_path: Path):
    rc = main([
        "explain-authscan",
        "--current", str(FIX / "schema3_loopback_insecure_exit1.json"),
        "--baseline", str(FIX / "schema3_loopback_secure_exit5.json"),
        "--fail-on-new",
    ])
    assert rc == EXIT_VERDICT_ABSTAINED
    rc_same = main([
        "explain-authscan",
        "--current", str(FIX / "schema3_loopback_insecure_exit1.json"),
        "--baseline", str(FIX / "schema3_loopback_insecure_exit1.json"),
        "--fail-on-new",
    ])
    assert rc_same == EXIT_OK


# --- workflow contract -----------------------------------------------------------

def test_workflow_run_blocks_do_not_interpolate_expressions():
    for step in _steps():
        assert "${{" not in step.get("run", ""), step.get("name")


def test_workflow_starts_bundled_server_by_default_and_uses_required_scanner_flags():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "scripts/ci_loopback_mcp_server.py" in text
    scan = [st for st in _steps() if st["name"].startswith("Run mcp-authscan")]
    assert scan and "|| true" not in scan[0]["text"]
    assert "scripts/ci_predeploy_scan.py" in scan[0]["text"]
    gate = SCAN_GATE.read_text(encoding="utf-8")
    for flag in ("--contact", "--authorized-by", "--auth-basis", "--allow-private"):
        assert flag in gate
    start = [s for s in _steps() if s["name"] == "Start local loopback MCP test server"]
    assert start and not any(l.strip().startswith("if:") for l in start[0]["text"].splitlines())


def test_workflow_fails_closed_on_missing_configured_baseline():
    steps = [s for s in _steps() if s["name"] == "Check configured baseline exists"]
    assert steps
    assert "exit 2" in _run_of(steps[0])
    explain = _run_of([s for s in _steps() if s["name"].startswith("Explain new")][0])
    assert '[ -f "$BASELINE_PATH" ]' not in explain


def test_workflow_uploads_explanations_only_not_raw_reports_or_evidence():
    upload = [s for s in _steps() if "uses: actions/upload-artifact" in s["text"]][0]["text"]
    block = upload.split("path: |\n", 1)[1].split("if-no-files-found", 1)[0]
    paths = [p.strip() for p in block.splitlines() if p.strip()]
    assert paths == [
        "${{ runner.temp }}/vata-authscan/authscan_diff.json",
        "${{ runner.temp }}/vata-authscan/pr_authscan_summary.md",
    ]


# --- scan gate --------------------------------------------------------------------

def _gate(tmp_path: Path, target: str, **extra: str) -> tuple[int, dict]:
    env = dict(os.environ)
    env.update({
        "TARGET_URL": target,
        "ALLOWED_HOST": "",
        "REPORT_PATH": str(tmp_path / "report.json"),
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "STATUS_PATH": str(tmp_path / "status.json"),
    })
    env.update(extra)
    p = subprocess.run([sys.executable, str(SCAN_GATE)], env=env, capture_output=True, text=True)
    status = json.loads((tmp_path / "status.json").read_text(encoding="utf-8"))
    return p.returncode, status


def test_gate_fails_closed_on_unreachable_loopback_target(tmp_path: Path):
    rc, status = _gate(tmp_path, f"http://127.0.0.1:{_free_port()}/mcp")
    assert rc == 2
    assert status["usable"] is False
    assert status["scanner_exit"] == 3


def test_gate_refuses_unauthorized_non_loopback_target_without_scanning(tmp_path: Path):
    rc, status = _gate(tmp_path, "https://unauthorized.example.com/mcp")
    assert rc == 2
    assert "scanner_exit" not in status


@pytest.mark.parametrize("profile,expected_scanner_exit", [("secure", 5), ("insecure", 1)])
def test_gate_accepts_real_loopback_scans_with_findings_or_incomplete_assessment(tmp_path: Path, profile: str, expected_scanner_exit: int):
    port = _free_port()
    srv = subprocess.Popen([sys.executable, str(SERVER), "--profile", profile, "--port", str(port)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 15
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        rc, status = _gate(tmp_path, f"http://127.0.0.1:{port}/mcp")
    finally:
        srv.terminate()
        srv.wait(timeout=10)
    assert rc == 0
    assert status["usable"] is True
    assert status["scanner_exit"] == expected_scanner_exit
    assert status["schema_version"] == 3
