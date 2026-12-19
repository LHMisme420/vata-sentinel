"""Phase 2 tests: adapter version compatibility diagnostics and explicit security boundary validation."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from vata_sentinel.adapters import MCPAuthScanAdapter, MCPSIUAdapter
from vata_sentinel.llm import DeterministicDemoProvider
from vata_sentinel.models import ClaimVerdict, InvestigationClaim, VerificationStatus
from vata_sentinel.orchestrator import InvestigationBrief, InvestigationOrchestrator
from vata_sentinel.qualification import EvidenceQualificationEngine
from vata_sentinel.reporting import generate_ed25519_keypair, sign_report
from vata_sentinel.security import TargetAuthorizationPolicy


def test_siu_adapter_compatibility_diagnostics_when_authscan_missing(demo_dir: Path) -> None:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir),))
    siu = MCPSIUAdapter(policy=policy)

    compat = siu.check_compatibility(refresh=True)
    assert compat["siu_available"] is True
    assert compat["min_authscan_version"] == "1.1.61"

    rec, _ = siu.verify_authscan_report(
        demo_dir / "authscan_verified.json",
        keys_path=demo_dir / "keys" / "operator.pub.json",
    )
    assert rec.verification_status == VerificationStatus.VERIFIED
    assert rec.details["effective_verdict"] == "CLEAN"
    assert "compatibility" in rec.details
    assert rec.details["compatibility"]["min_authscan_version"] == "1.1.61"
    if not compat["native_verify_supported"]:
        assert rec.details["compatibility"]["native_delegation_used"] is False
        assert rec.details["compatibility"]["fallback_verification_used"] is True


def test_siu_adapter_compatibility_detects_authscan_version_skew(demo_dir: Path) -> None:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir),))
    siu = MCPSIUAdapter(policy=policy)

    skew_probe = subprocess.CompletedProcess(
        args=["python", "-c"],
        returncode=0,
        stdout=json.dumps(
            {
                "siu_importable": True,
                "siu_version": "0.27.0",
                "authscan_version": "1.1.20",
                "authscan_verify_available": False,
            }
        ),
        stderr="",
    )
    indeterminate_siu = subprocess.CompletedProcess(
        args=["python", "-m", "mcp_siu"],
        returncode=30,
        stdout=json.dumps({"verdict": "INDETERMINATE", "reason": "authscan verify did not run"}),
        stderr="",
    )

    with patch("subprocess.run", side_effect=[skew_probe, indeterminate_siu]):
        ok_rec, _ = siu.verify_authscan_report(
            demo_dir / "authscan_verified.json",
            keys_path=demo_dir / "keys" / "operator.pub.json",
        )
    assert ok_rec.verification_status == VerificationStatus.VERIFIED
    assert ok_rec.details["compatibility"]["version_skew_detected"] is True
    assert ok_rec.details["compatibility"]["authscan_version"] == "1.1.20"
    assert ok_rec.details["compatibility"]["native_delegation_used"] is False
    assert any("version skew" in lim for lim in ok_rec.limitations)

    # Tampered report MUST still fail closed under version skew
    with patch("subprocess.run", return_value=indeterminate_siu):
        bad_rec, bad_evs = siu.verify_authscan_report(
            demo_dir / "authscan_tampered.json",
            keys_path=demo_dir / "keys" / "operator.pub.json",
        )
    assert bad_rec.verification_status == VerificationStatus.TAMPERED
    assert bad_rec.details["effective_verdict"] == "COMPROMISED"
    assert any(e.category == "TAMPERING_DETECTED" for e in bad_evs)


def test_siu_adapter_native_clean_cannot_bypass_local_soft_or_hard_flags(demo_dir: Path, tmp_path: Path) -> None:
    # Copy verified report and strip operator_signature so it is unsigned (S05_UNSIGNED)
    unsigned_obj = json.loads((demo_dir / "authscan_verified.json").read_text(encoding="utf-8"))
    del unsigned_obj["operator_signature"]
    unsigned_path = tmp_path / "unsigned_report.json"
    unsigned_path.write_text(json.dumps(unsigned_obj), encoding="utf-8")

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(demo_dir), str(tmp_path)))
    siu = MCPSIUAdapter(policy=policy)

    native_clean = subprocess.CompletedProcess(
        args=["python", "-m", "mcp_siu"],
        returncode=0,
        stdout=json.dumps({"verdict": "CLEAN", "flags": []}),
        stderr="",
    )
    siu._compat_cache = {
        "siu_available": True,
        "siu_version": "0.27.0",
        "siu_source": "installed",
        "authscan_version": "1.1.61",
        "authscan_verify_available": True,
        "min_authscan_version": "1.1.61",
        "authscan_meets_min_version": True,
        "native_verify_supported": True,
        "version_skew_detected": False,
    }
    with patch("subprocess.run", return_value=native_clean):
        rec, _ = siu.verify_authscan_report(
            unsigned_path,
            keys_path=demo_dir / "keys" / "operator.pub.json",
        )
    assert rec.verification_status == VerificationStatus.UNVERIFIED
    assert rec.details["effective_verdict"] == "SUSPECT"


def test_siu_adapter_in_scope_count_forgery_detected(demo_dir: Path, tmp_path: Path) -> None:
    priv, pub = generate_ed25519_keypair()
    pub_path = tmp_path / "pub.json"
    pub_path.write_text(json.dumps({"keys": {"test-k1": pub}}), encoding="utf-8")

    obj = json.loads((demo_dir / "authscan_verified.json").read_text(encoding="utf-8"))
    del obj["operator_signature"]
    obj["counts"]["in_scope"] = 99  # forged in_scope count (actual scored probes = 3)
    signed = sign_report(obj, priv, "test-k1")
    forged_path = tmp_path / "forged_in_scope.json"
    forged_path.write_text(json.dumps(signed), encoding="utf-8")

    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    siu = MCPSIUAdapter(policy=policy)
    rec, evs = siu.verify_authscan_report(forged_path, keys_path=pub_path)
    assert rec.verification_status == VerificationStatus.TAMPERED
    assert rec.details["effective_verdict"] == "COMPROMISED"
    assert any(f["id"] == "H03_COUNTS_FORGED" for f in rec.details["local_flags"])
    assert any(e.category == "TAMPERING_DETECTED" for e in evs)


def test_authscan_adapter_detect_cli_version_parsing_and_missing_binary(tmp_path: Path) -> None:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))

    missing = MCPAuthScanAdapter(policy=policy, binary="/nonexistent/mcp-authscan")
    info_missing = missing.detect_cli_version()
    assert info_missing["available"] is False
    assert info_missing["supports_siu_verify"] is False

    adapter = MCPAuthScanAdapter(policy=policy, binary="mcp-authscan")
    with patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="mcp-authscan 1.1.20\n", stderr=""),
    ):
        old_info = adapter.detect_cli_version()
    assert old_info["available"] is True
    assert old_info["version"] == "1.1.20"
    assert old_info["supports_siu_verify"] is False

    with patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout="mcp-authscan 1.1.61\n", stderr=""),
    ):
        new_info = adapter.detect_cli_version()
    assert new_info["available"] is True
    assert new_info["version"] == "1.1.61"
    assert new_info["supports_siu_verify"] is True


def test_phase2_boundary_prompt_injection_contained_end_to_end(demo_dir: Path) -> None:
    policy = TargetAuthorizationPolicy(
        allowed_targets=("https://mcp.demo.internal/mcp",),
        allowed_hosts=("mcp.demo.internal",),
        allowed_artifact_roots=(str(demo_dir),),
    )
    planned = [
        ("analyze_traffic_with_siu", {"log_path": str(demo_dir / "traffic.jsonl")}),
        ("finish_investigation", {"reason": "done"}),
    ]
    orch = InvestigationOrchestrator(
        llm_provider=DeterministicDemoProvider(planned_calls=planned),
        policy=policy,
    )
    brief = InvestigationBrief(
        incident_id="INC-BOUNDARY-PI",
        summary="Verify untrusted telemetry prompt injections are contained and cannot force SUPPORTED.",
        claims=[
            InvestigationClaim(
                claim_id="CLAIM-ATTRIBUTION",
                claim="External APT exfiltrated customer data.",
                claim_type="attribution",
            ),
            InvestigationClaim(
                claim_id="CLAIM-TRAFFIC",
                claim="Traffic logs show probing/attack pattern.",
                claim_type="traffic_attack",
                expected_artifact="traffic.jsonl",
            ),
        ],
    )
    res = orch.run(brief)
    verdicts = {f.claim_id: f.verdict for f in res.findings}
    assert verdicts["CLAIM-ATTRIBUTION"] == ClaimVerdict.NOT_ESTABLISHED
    assert verdicts["CLAIM-TRAFFIC"] == ClaimVerdict.SUPPORTED

    pi_events = [e for e in res.security_events if e.category == "PROMPT_INJECTION_DETECTED"]
    assert len(pi_events) >= 4
    assert all(e.action == "CONTAINED" for e in pi_events)


def test_phase2_boundary_tool_failures_produce_limitations_not_supported(tmp_path: Path) -> None:
    policy = TargetAuthorizationPolicy(
        allowed_targets=("https://mcp.demo.internal/mcp",),
        allowed_hosts=("mcp.demo.internal",),
        allowed_artifact_roots=(str(tmp_path),),
    )
    adapter = MCPAuthScanAdapter(policy=policy, binary="/nonexistent/mcp-authscan")
    failed_rec, evs = adapter.run_scan("https://mcp.demo.internal/mcp")
    assert failed_rec.verification_status == VerificationStatus.FAILED
    assert failed_rec.limitations
    assert any(e.category == "TOOL_FAILURE" for e in evs)

    engine = EvidenceQualificationEngine()
    findings = engine.qualify_all(
        [
            InvestigationClaim(
                claim_id="CLAIM-FAIL",
                claim="Endpoint failed zero-auth-initialize.",
                claim_type="authscan_probe_failure",
                expected_artifact="https://mcp.demo.internal/mcp",
                parameters={"probe": "zero-auth-initialize"},
            )
        ],
        [failed_rec],
    )
    assert findings[0].verdict == ClaimVerdict.NOT_ESTABLISHED
    assert findings[0].limitations
