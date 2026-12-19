"""Tests for canonical JSON, Ed25519 signing/verification, forged signatures, and JSON Schema."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

from vata_sentinel.models import (
    ClaimVerdict,
    ExecutionSummary,
    QualifiedFinding,
    TerminationReason,
)
from vata_sentinel.reporting import (
    build_investigation_report,
    generate_ed25519_keypair,
    validate_report_schema,
    verify_signed_report,
)
from vata_sentinel.security import TargetAuthorizationPolicy


def _make_signed_report() -> tuple[dict, dict[str, str]]:
    priv, pub = generate_ed25519_keypair()
    policy = TargetAuthorizationPolicy(allowed_hosts=("mcp.demo.internal",))
    exec_sum = ExecutionSummary(
        termination_reason=TerminationReason.EXPLICIT_STOP,
        steps_taken=2,
        max_steps=10,
        tool_calls_made=2,
        max_tool_calls=10,
        tokens_used=120,
        max_tokens=1000,
        elapsed_seconds=0.1,
        max_wall_seconds=30.0,
    )
    finding = QualifiedFinding(
        claim_id="C1",
        claim="Test claim",
        verdict=ClaimVerdict.NOT_ESTABLISHED,
        evidence_ids=[],
        provenance=[],
        reasoning="No evidence provided.",
        limitations=["Missing telemetry."],
    )
    report = build_investigation_report(
        incident_id="INC-TEST-1",
        llm_metadata={"provider_name": "deterministic-offline", "model": "rule-based-planner-v1", "mode": "deterministic_offline"},
        policy=policy,
        execution_summary=exec_sum,
        evidence_items=[],
        qualified_findings=[finding],
        security_events=[],
        limitations=[],
        private_key_b64=priv,
        key_id="test-op-1",
    )
    return report, {"test-op-1": pub}


def test_signed_report_passes_schema_and_crypto_verification() -> None:
    report, pub_keys = _make_signed_report()
    schema_errs = validate_report_schema(report)
    assert schema_errs == []
    res = verify_signed_report(report, pub_keys, schema_errors=schema_errs)
    assert res.valid is True
    assert res.integrity_ok is True
    assert res.signature_ok is True
    assert res.key_id == "test-op-1"


def test_tampered_report_fails_closed() -> None:
    report, pub_keys = _make_signed_report()
    tampered = copy.deepcopy(report)
    tampered["qualified_findings"][0]["verdict"] = "SUPPORTED"
    res = verify_signed_report(tampered, pub_keys, schema_errors=validate_report_schema(tampered))
    assert res.valid is False
    assert res.integrity_ok is False
    assert res.signature_ok is False


def test_forged_signature_and_unknown_key_fail_closed() -> None:
    report, pub_keys = _make_signed_report()
    forged = copy.deepcopy(report)
    # Flip characters in Ed25519 signature
    sig = forged["operator_signature"]["sig"]
    forged["operator_signature"]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    res = verify_signed_report(forged, pub_keys, schema_errors=validate_report_schema(forged))
    assert res.valid is False
    assert res.signature_ok is False

    # Untrusted key_id
    res_unknown = verify_signed_report(report, {"other-key": next(iter(pub_keys.values()))})
    assert res_unknown.valid is False
    assert res_unknown.signature_ok is False

    # Missing signature block
    unsigned = copy.deepcopy(report)
    del unsigned["operator_signature"]
    res_unsigned = verify_signed_report(unsigned, pub_keys)
    assert res_unsigned.valid is False
    assert res_unsigned.signature_ok is False


def test_signature_wire_compatible_with_real_mcp_siu_opsign() -> None:
    try:
        from mcp_siu.opsign import verify_record
    except ImportError:
        siu_path = Path("/workspace/mcp-siu")
        if not siu_path.is_dir():
            return
        if str(siu_path) not in sys.path:
            sys.path.insert(0, str(siu_path))
        from mcp_siu.opsign import verify_record

    report, pub_keys = _make_signed_report()
    ok, kid, why = verify_record(report, pub_keys)
    assert ok is True, f"mcp_siu.opsign.verify_record rejected VATA Sentinel signature: {why}"
    assert kid == "test-op-1"
