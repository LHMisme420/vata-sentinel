"""Tests for EvidenceQualificationEngine: SUPPORTED, CONTRADICTED, NOT_ESTABLISHED."""

from __future__ import annotations

from vata_sentinel.models import (
    ClaimVerdict,
    EvidenceRecord,
    InvestigationClaim,
    VerificationStatus,
    utc_now_iso,
)
from vata_sentinel.qualification import EvidenceQualificationEngine

DUMMY_SHA = "a" * 64


def _ev(
    ev_id: str,
    kind: str,
    status: VerificationStatus,
    artifact: str = "report.json",
    details: dict | None = None,
    limitations: list[str] | None = None,
) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=ev_id,
        source_tool="test-tool",
        kind=kind,
        artifact_uri=artifact,
        sha256=DUMMY_SHA,
        collected_at=utc_now_iso(),
        verification_status=status,
        summary="summary",
        details=details or {},
        limitations=limitations or [],
    )


def test_unverified_authscan_cannot_support_claim() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C1", "Endpoint lacks auth", "authscan_finding", "report.json", {"probe_name": "zero-auth-initialize"})
    as_ev = _ev("ev-1", "authscan_report", VerificationStatus.UNVERIFIED, "report.json", {"failed_probes": [{"name": "zero-auth-initialize"}]})
    finding = eng.qualify_claim(claim, [as_ev])
    assert finding.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert finding.limitations


def test_verified_authscan_plus_siu_supports_claim() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C1", "Endpoint lacks auth", "authscan_finding", "report.json", {"probe_name": "zero-auth-initialize"})
    as_ev = _ev("ev-1", "authscan_report", VerificationStatus.UNVERIFIED, "report.json", {"failed_probes": [{"name": "zero-auth-initialize"}]})
    siu_ev = _ev("ev-2", "siu_report_verification", VerificationStatus.VERIFIED, "report.json", {"effective_verdict": "CLEAN"})
    finding = eng.qualify_claim(claim, [as_ev, siu_ev])
    assert finding.verdict == ClaimVerdict.SUPPORTED
    assert finding.evidence_ids == ["ev-1", "ev-2"]
    assert len(finding.provenance) == 2


def test_tampered_report_contradicts_authenticity_claim() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C2", "Report is authentic", "report_integrity", "bad.json")
    siu_ev = _ev(
        "ev-siu-1",
        "siu_report_verification",
        VerificationStatus.TAMPERED,
        "bad.json",
        {"effective_verdict": "COMPROMISED", "local_flags": [{"id": "H03_COUNTS_FORGED"}]},
    )
    finding = eng.qualify_claim(claim, [siu_ev])
    assert finding.verdict == ClaimVerdict.CONTRADICTED
    assert "ev-siu-1" in finding.evidence_ids


def test_missing_evidence_yields_not_established() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C3", "Traffic shows attack", "traffic_attack", "missing.jsonl")
    finding = eng.qualify_claim(claim, [])
    assert finding.verdict == ClaimVerdict.NOT_ESTABLISHED
    assert finding.evidence_ids == []
    assert finding.limitations


def test_contradictory_generic_evidence_yields_contradicted() -> None:
    eng = EvidenceQualificationEngine()
    claim = InvestigationClaim("C4", "Token was never replayed", "generic", "trace.json")
    ev_sup = _ev("ev-a", "custom", VerificationStatus.VERIFIED, "trace.json", {"supports_claim_id": "C4"})
    ev_con = _ev("ev-b", "custom", VerificationStatus.VERIFIED, "trace.json", {"contradicts_claim_id": "C4"})
    finding = eng.qualify_claim(claim, [ev_sup, ev_con])
    assert finding.verdict == ClaimVerdict.CONTRADICTED
    assert "ev-b" in finding.evidence_ids
