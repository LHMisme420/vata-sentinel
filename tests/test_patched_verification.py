"""Fixtures and verification tests for patched-claim verification (SPEC.md)."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "patched_verification" / "cases.json"


def test_patched_verification_fixtures_cover_both_directions():
    doc = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert doc["schema"] == "vata-patched-verification-fixture-cases-v1"
    cases = doc["cases"]
    assert {c["direction"] for c in cases} == {"must-trigger", "must-not-trigger"}
    assert {c["expected_verdict"] for c in cases} == {
        "PATCHED_SUPPORTED",
        "PATCHED_CONTRADICTED",
        "UNKNOWN",
    }
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
