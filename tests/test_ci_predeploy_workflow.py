from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from vata_sentinel.ci_explain import CIAuthscanError, explain_authscan_diff, validate_target_scope
from vata_sentinel.cli import EXIT_OK, EXIT_VERDICT_ABSTAINED, main

ROOT = Path(__file__).resolve().parents[1]
FIX = Path(__file__).parent / "fixtures" / "ci_authscan"
WORKFLOW = ROOT / ".github" / "workflows" / "mcp-predeploy-authscan.yml"
FLOOR_GATE_WORKFLOW = ROOT / ".github" / "workflows" / "release-floor-gate.yml"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release-v0.6.0.yml"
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


# --- parser against real schema-3 static output ---------------------------------

def test_real_schema3_static_clean_report_passes():
    doc = _load("schema3_static_clean_exit0.json")
    assert doc["schema_version"] == 3 and doc["scan_mode"] == "SOURCE_CODE_ASSESSMENT"
    diff = explain_authscan_diff(doc, min_severity="MEDIUM")
    assert diff["status"] == "PASS"
    assert diff["target_host"] == "local-static"
    assert diff["counts"]["current_total"] == 0


def test_real_schema3_static_vuln_report_is_flagged_and_baseline_deduped_across_checkouts():
    vuln = _load("schema3_static_vuln_exit0.json")
    clean = _load("schema3_static_clean_exit0.json")
    assert vuln["schema_version"] == 3 and vuln["scan_mode"] == "SOURCE_CODE_ASSESSMENT"
    diff = explain_authscan_diff(vuln, clean, min_severity="MEDIUM")
    assert diff["status"] == "REGRESSION_DETECTED"
    assert diff["counts"]["new_blocking"] == 1
    assert any(e["rule"] == "A4" for e in diff["new_finding_explanations"])

    # Same finding under a different checkout directory prefix (e.g. PR base worktree) is unchanged.
    relocated_base = json.loads(json.dumps(vuln))
    relocated_base["target"] = "/runner/base-tree"
    for f in relocated_base["findings"]:
        f["file"] = f["file"].replace("fixtures/vuln_app/", "/runner/base-tree/")
    diff_same = explain_authscan_diff(vuln, relocated_base, min_severity="MEDIUM")
    assert diff_same["status"] == "PASS"
    assert diff_same["counts"]["new_blocking"] == 0
    assert diff_same["counts"]["unchanged"] == 1


def test_real_schema3_static_cli_exit_codes():
    rc_fail = main([
        "explain-authscan",
        "--current", str(FIX / "schema3_static_vuln_exit0.json"),
        "--baseline", str(FIX / "schema3_static_clean_exit0.json"),
        "--fail-on-new",
    ])
    assert rc_fail == EXIT_VERDICT_ABSTAINED
    rc_pass = main([
        "explain-authscan",
        "--current", str(FIX / "schema3_static_clean_exit0.json"),
        "--fail-on-new",
    ])
    assert rc_pass == EXIT_OK


def test_validate_target_scope_rejects_traversal_and_unauthorized_hosts():
    assert validate_target_scope(".") == "local-static"
    assert validate_target_scope("http://127.0.0.1:18771/mcp") == "127.0.0.1"
    with pytest.raises(CIAuthscanError):
        validate_target_scope("../outside")
    with pytest.raises(CIAuthscanError):
        validate_target_scope("https://unauthorized.example.com/mcp")


# --- workflow contract -----------------------------------------------------------

def test_workflow_run_blocks_do_not_interpolate_expressions():
    for step in _steps():
        assert "${{" not in _run_of(step), step.get("name")


def test_workflow_defaults_to_static_scan_retains_live_mode_and_uses_required_flags():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "|| 'static'" in text
    assert '"src/**"' in text and '"scripts/**"' in text and '"pyproject.toml"' in text
    assert "scripts/ci_loopback_mcp_server.py" in text
    scans = [st for st in _steps() if st["name"].startswith("Run mcp-authscan")]
    assert len(scans) >= 2
    for st in scans:
        assert "|| true" not in st["text"], st["name"]
        assert "scripts/ci_predeploy_scan.py" in st["text"], st["name"]
    gate = SCAN_GATE.read_text(encoding="utf-8")
    for flag in ("--contact", "--authorized-by", "--auth-basis", "--allow-private"):
        assert flag in gate
    start = [s for s in _steps() if s["name"].startswith("Start local loopback MCP server")]
    assert start and any("env.SCAN_MODE == 'live'" in l for l in start[0]["text"].splitlines())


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


def test_release_workflow_blocks_publishing_on_mcp_siu_floor_gate():
    gate_wf = FLOOR_GATE_WORKFLOW.read_text(encoding="utf-8")
    assert "workflow_call:" in gate_wf
    assert "scripts/check_siu_floor.py" in gate_wf
    rel_wf = RELEASE_WORKFLOW.read_text(encoding="utf-8")
    assert "uses: ./.github/workflows/release-floor-gate.yml" in rel_wf
    assert "needs: [verify-and-build, mcp-siu-floor-gate]" in rel_wf


# --- scan gate (live & static) ----------------------------------------------------

def _gate(tmp_path: Path, target: str, **extra: str) -> tuple[int, dict]:
    env = dict(os.environ)
    env.update({
        "SCAN_MODE": "live",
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


def _gate_static(tmp_path: Path, target_path: Path, **extra: str) -> tuple[int, dict]:
    env = dict(os.environ)
    env.update({
        "SCAN_MODE": "static",
        "TARGET_PATH": str(target_path),
        "TARGET_URL": "",
        "REPORT_PATH": str(tmp_path / "static_report.json"),
        "EVIDENCE_DIR": str(tmp_path / "static_evidence"),
        "STATUS_PATH": str(tmp_path / "static_status.json"),
    })
    env.update(extra)
    p = subprocess.run([sys.executable, str(SCAN_GATE)], env=env, capture_output=True, text=True)
    status = json.loads((tmp_path / "static_status.json").read_text(encoding="utf-8"))
    return p.returncode, status


def test_gate_static_clean_and_vulnerable_dirs_and_missing_path(tmp_path: Path):
    # Use a neutral temp directory without "test_" in the path so mcp-authscan's
    # default test-path exclusion does not skip the synthetic application files.
    with tempfile.TemporaryDirectory(prefix="vata_static_app_") as td:
        base = Path(td)
        clean_dir = base / "clean_app"
        clean_dir.mkdir()
        (clean_dir / "mcp_handler.py").write_text("def ok(x: str) -> str:\n    return x\n", encoding="utf-8")
        rc_clean, st_clean = _gate_static(tmp_path / "run_clean", clean_dir)
        assert rc_clean == 0
        assert st_clean["usable"] is True
        assert st_clean["findings_count"] == 0

        vuln_dir = base / "vuln_app"
        vuln_dir.mkdir()
        (vuln_dir / "mcp_handler.py").write_text(
            "import urllib.request\ndef fetch(user_url: str) -> bytes:\n    return urllib.request.urlopen(user_url).read()\n",
            encoding="utf-8",
        )
        rc_vuln, st_vuln = _gate_static(tmp_path / "run_vuln", vuln_dir)
        assert rc_vuln == 0
        assert st_vuln["usable"] is True
        assert st_vuln["findings_count"] >= 1
        report = json.loads((tmp_path / "run_vuln" / "static_report.json").read_text(encoding="utf-8"))
        diff = explain_authscan_diff(report, min_severity="MEDIUM")
        assert diff["status"] == "REGRESSION_DETECTED"

        rc_missing, st_missing = _gate_static(tmp_path / "run_missing", base / "does_not_exist")
        assert rc_missing == 2
        assert st_missing["usable"] is False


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
