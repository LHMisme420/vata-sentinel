"""Fixtures and tests for combined MCP deployment evidence packs."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "deployment_evidence" / "cases.json"


def test_deployment_evidence_fixtures_cover_both_directions():
    doc = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert doc["schema"] == "vata-deployment-evidence-fixture-cases-v1"
    cases = doc["cases"]
    assert {c["direction"] for c in cases} == {"must-trigger", "must-not-trigger"}
    assert {c["expected_deployment_verdict"] for c in cases} == {
        "SUPPORTED",
        "CONTRADICTED",
        "NOT_ESTABLISHED",
    }
