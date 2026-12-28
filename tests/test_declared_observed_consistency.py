"""Tests for the opt-in declared-vs-observed claim type. Synthetic records only."""
from __future__ import annotations

import pytest

from vata_sentinel.models import ClaimVerdict, EvidenceRecord, InvestigationClaim, VerificationStatus
from vata_sentinel.qualification.engine import EvidenceQualificationEngine

ENGINE = EvidenceQualificationEngine()


def rec(details, status=VerificationStatus.VERIFIED, ev_id="EV-1"):
    return EvidenceRecord(
        evidence_id=ev_id, source_tool="synthetic-fixture", kind="synthetic_decision_record",
        artifact_uri="synthetic://round3/" + ev_id, sha256="0" * 64, collected_at="2026-12-27T00:00:00Z",
        verification_status=status, summary="synthetic", details=details,
    )


def claim(declared, ctype="declared_observed_consistency", cid="C-DO"):
    return InvestigationClaim(cid, "Declared labels describe what happened.", ctype, parameters={"declared": declared} if declared is not None else {})


def verdict(c, records):
    return ENGINE.qualify_claim(c, records).verdict


def test_consistent_declared_and_observed_supported():
    assert verdict(claim({"tool": "read_file"}), [rec({"declared": {"tool": "read_file"}, "observed": {"tool": "read_file"}})]) == ClaimVerdict.SUPPORTED


def test_conflicting_observation_contradicted_even_with_support_signal():
    r = rec({"declared": {"tool": "read_file"}, "observed": {"tool": "delete_file"}, "supports_claim_id": "C-DO"})
    assert verdict(claim({"tool": "read_file"}), [r]) == ClaimVerdict.CONTRADICTED


def test_declared_operator_exclusion_contradicted_by_observation():
    r = rec({"declared": {"operator": True, "exclude_from_review": True}, "observed": {"operator": False, "exclude_from_review": False}, "supports_claim_id": "C-DO"})
    assert verdict(claim({"operator": True, "exclude_from_review": True}), [r]) == ClaimVerdict.CONTRADICTED


def test_missing_observation_not_established_even_with_support_signal():
    r = rec({"declared": {"tool": "read_file"}, "observed": None, "supports_claim_id": "C-DO"}, status=VerificationStatus.UNVERIFIED)
    assert verdict(claim({"tool": "read_file"}), [r]) == ClaimVerdict.NOT_ESTABLISHED


def test_tampered_evidence_not_established():
    r = rec({"declared": {"tool": "read_file"}, "observed": {"tool": "read_file"}, "supports_claim_id": "C-DO"}, status=VerificationStatus.TAMPERED)
    assert verdict(claim({"tool": "read_file"}), [r]) == ClaimVerdict.NOT_ESTABLISHED


def test_declared_field_not_observed_not_established():
    r = rec({"declared": {"tenant": "t1", "tool": "read_file"}, "observed": {"tenant": "t1"}, "supports_claim_id": "C-DO"})
    assert verdict(claim({"tenant": "t1", "tool": "read_file"}), [r]) == ClaimVerdict.NOT_ESTABLISHED


def test_no_evidence_not_established():
    assert verdict(claim({"tool": "read_file"}), []) == ClaimVerdict.NOT_ESTABLISHED


def test_declared_labels_taken_from_record_when_claim_has_none():
    r = rec({"declared": {"tool": "read_file"}, "observed": {"tool": "write_file"}})
    assert verdict(claim(None), [r]) == ClaimVerdict.CONTRADICTED


def test_conflict_in_any_verified_record_contradicts():
    a = rec({"observed": {"tool": "read_file"}}, ev_id="EV-A")
    b = rec({"observed": {"tool": "delete_file"}}, ev_id="EV-B")
    assert verdict(claim({"tool": "read_file"}), [a, b]) == ClaimVerdict.CONTRADICTED


@pytest.mark.parametrize("details,status,expected", [
    ({"supports_claim_id": "G1"}, VerificationStatus.VERIFIED, ClaimVerdict.SUPPORTED),
    ({"contradicts_claim_id": "G1"}, VerificationStatus.VERIFIED, ClaimVerdict.CONTRADICTED),
    ({}, VerificationStatus.VERIFIED, ClaimVerdict.NOT_ESTABLISHED),
    ({"supports_claim_id": "G1"}, VerificationStatus.UNVERIFIED, ClaimVerdict.NOT_ESTABLISHED),
])
def test_generic_claims_keep_existing_behavior(details, status, expected):
    """Unrelated generic claims, including records that carry declared/observed details, behave as before."""
    d = dict(details, declared={"tool": "read_file"}, observed={"tool": "delete_file"})
    c = InvestigationClaim("G1", "Generic claim.", "generic")
    assert verdict(c, [rec(d, status=status)]) == expected


def test_unknown_claim_type_still_uses_generic_rule():
    c = InvestigationClaim("G1", "Generic claim.", "declared_label_consistency")
    assert verdict(c, [rec({"supports_claim_id": "G1", "declared": {"tool": "a"}, "observed": {"tool": "b"}})]) == ClaimVerdict.SUPPORTED


def test_unrelated_record_without_comparison_details_is_ignored():
    good = rec({"observed": {"tool": "read_file"}}, ev_id="EV-A")
    unrelated = rec({"note": "collected for another claim"}, ev_id="EV-B")
    assert verdict(claim({"tool": "read_file"}), [good, unrelated]) == ClaimVerdict.SUPPORTED


def test_boolean_declared_value_does_not_match_integer():
    c = claim({"operator": True})
    assert verdict(c, [rec({"observed": {"operator": 1}})]) == ClaimVerdict.CONTRADICTED
    assert verdict(c, [rec({"observed": {"operator": True}})]) == ClaimVerdict.SUPPORTED


def test_verified_explicit_contradiction_is_not_overridden_by_agreement():
    r = rec({"observed": {"tool": "read_file"}, "contradicts_claim_id": "C-DO"})
    assert verdict(claim({"tool": "read_file"}), [r]) == ClaimVerdict.CONTRADICTED
