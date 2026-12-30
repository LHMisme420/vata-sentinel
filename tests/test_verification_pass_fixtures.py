"""Fixture-loading checks for the verification-pass cases (no behavior asserted here)."""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).parent / "fixtures"


def _load(rel: str, schema: str) -> list[dict]:
    doc = json.loads((HERE / rel).read_text(encoding="utf-8"))
    assert doc["schema"] == schema
    return doc["cases"]


def test_deployment_verification_cases_cover_both_directions():
    cases = _load("deployment_evidence/verification_cases.json", "vata-deployment-evidence-verification-cases-v1")
    assert {c["direction"] for c in cases} == {"must-trigger", "must-not-trigger"}
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))


def test_patched_verification_cases_cover_must_trigger():
    cases = _load("patched_verification/verification_cases.json", "vata-patched-verification-verification-cases-v1")
    assert {c["direction"] for c in cases} == {"must-trigger"}
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))
