"""Fixtures and verification tests for agent configuration file integrity."""

from __future__ import annotations

import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "agent_config" / "cases.json"


def test_agent_config_fixtures_cover_both_directions():
    doc = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert doc["schema"] == "vata-agent-config-fixture-cases-v1"
    cases = doc["cases"]
    directions = {c["direction"] for c in cases}
    assert directions == {"must-trigger", "must-not-trigger"}
    verdicts = {c["expected_verdict"] for c in cases}
    assert verdicts == {"SUPPORTED", "CONTRADICTED", "NOT_ESTABLISHED"}
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
