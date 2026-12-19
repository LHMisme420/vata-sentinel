"""Tests for AuthScan and SIU adapters: failure modes and real upstream tool integration."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

from vata_sentinel.adapters import MCPAuthScanAdapter, MCPSIUAdapter
from vata_sentinel.models import VerificationStatus
from vata_sentinel.security import TargetAuthorizationPolicy


def test_authscan_missing_binary_and_timeout_and_malformed_json(tmp_path: Path) -> None:
    policy = TargetAuthorizationPolicy(
        allowed_targets=("https://mcp.demo.internal/mcp",),
        allowed_hosts=("mcp.demo.internal",),
        allowed_artifact_roots=(str(tmp_path),),
    )

    # 1. Missing binary
    adapter_missing = MCPAuthScanAdapter(policy=policy, binary="/nonexistent/mcp-authscan-bin")
    rec, evs = adapter_missing.run_scan("https://mcp.demo.internal/mcp")
    assert rec.verification_status == VerificationStatus.FAILED
    assert any(e.category == "TOOL_FAILURE" for e in evs)

    # 2. Subprocess timeout
    adapter = MCPAuthScanAdapter(policy=policy, binary="mcp-authscan", timeout_seconds=1.0)
    with patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["mcp-authscan"], timeout=1.0)):
        rec_t, evs_t = adapter.run_scan("https://mcp.demo.internal/mcp")
    assert rec_t.verification_status == VerificationStatus.FAILED
    assert "timed out" in rec_t.summary.lower()
    assert any(e.category == "TOOL_FAILURE" for e in evs_t)

    # 3. Non-zero abort exit code (exit 3: target validation failed)
    fake_abort = subprocess.CompletedProcess(args=["mcp-authscan"], returncode=3, stdout="", stderr="refused")
    with patch("subprocess.run", return_value=fake_abort):
        rec_e, evs_e = adapter.run_scan("https://mcp.demo.internal/mcp")
    assert rec_e.verification_status == VerificationStatus.FAILED
    assert rec_e.details["exit_code"] == 3

    # 4. Malformed JSON stdout with exit 0
    fake_bad_json = subprocess.CompletedProcess(args=["mcp-authscan"], returncode=0, stdout="{not-json", stderr="")
    with patch("subprocess.run", return_value=fake_bad_json):
        rec_j, evs_j = adapter.run_scan("https://mcp.demo.internal/mcp")
    assert rec_j.verification_status == VerificationStatus.FAILED
    assert "malformed json" in rec_j.summary.lower()


def test_authscan_ingest_malformed_and_missing_file(tmp_path: Path) -> None:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    adapter = MCPAuthScanAdapter(policy=policy)

    rec_miss, _ = adapter.ingest_report(tmp_path / "does_not_exist.json")
    assert rec_miss.verification_status == VerificationStatus.FAILED

    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    rec_bad, _ = adapter.ingest_report(bad)
    assert rec_bad.verification_status == VerificationStatus.FAILED


def test_siu_real_integration_traffic_canary_and_tamper(demo_dir: Path) -> None:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir),))
    siu = MCPSIUAdapter(policy=policy)

    # Real mcp-siu-traffic execution
    t_rec, t_evs = siu.analyze_traffic(demo_dir / "traffic.jsonl")
    assert t_rec.verification_status == VerificationStatus.VERIFIED
    assert t_rec.details["verdict"] in ("ATTACK_PATTERN_OBSERVED", "PROBED")
    assert any(e.category == "PROMPT_INJECTION_DETECTED" for e in t_evs)

    # Real mcp-siu-canary execution
    c_rec, c_evs = siu.verify_canary(
        demo_dir / "canary_token.txt",
        demo_dir / "keys" / "honeypot.pub.json",
        returned_at="2026-12-18T14:00:45Z",
    )
    assert c_rec.verification_status == VerificationStatus.VERIFIED
    assert c_rec.details["verdict"] == "VALID"

    # Tampered AuthScan report detection
    bad_rec, bad_evs = siu.verify_authscan_report(
        demo_dir / "authscan_tampered.json",
        keys_path=demo_dir / "keys" / "operator.pub.json",
    )
    assert bad_rec.verification_status == VerificationStatus.TAMPERED
    assert bad_rec.details["effective_verdict"] == "COMPROMISED"
    assert any(e.category == "TAMPERING_DETECTED" for e in bad_evs)

    # Verified AuthScan report check
    ok_rec, _ = siu.verify_authscan_report(
        demo_dir / "authscan_verified.json",
        keys_path=demo_dir / "keys" / "operator.pub.json",
    )
    assert ok_rec.verification_status == VerificationStatus.VERIFIED
    assert ok_rec.details["effective_verdict"] == "CLEAN"


def test_real_mcp_authscan_binary_version_if_installed() -> None:
    binary = shutil.which("mcp-authscan") or "/home/box/.local/bin/mcp-authscan"
    if not Path(binary).is_file():
        return
    proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0
    assert "mcp-authscan" in (proc.stdout + proc.stderr).lower()
