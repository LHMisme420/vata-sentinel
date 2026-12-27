from __future__ import annotations

import json
from pathlib import Path

from vata_sentinel.cli import EXIT_OK, main
from vata_sentinel.recommendations import generate_recommendations, render_recommendations_markdown

FIX = Path(__file__).parent / "fixtures" / "recommendations"


def _load(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_supported_finding_triggers_evidence_backed_advisory_actions():
    doc = generate_recommendations(_load("supported_config_url_report.json"))
    assert doc["execution_mode"] == "RECOMMENDATION_ONLY"
    assert doc["automated_execution"] is False
    types = {r["action_type"] for r in doc["recommendations"]}
    assert {"revoke_credential", "block_client", "draft_detection_rule"} <= types
    for r in doc["recommendations"]:
        assert r["automated_execution"] is False
        assert r["requires_human_approval"] is True
        assert r["evidence_refs"]["claim_id"] == "C-7001"
        assert r["evidence_refs"]["evidence_ids"] == ["EV-7001"]
        assert r["evidence_refs"]["report_sha256"] == "f" * 64


def test_auth_token_canary_hit_flagged_for_separate_review_not_cleared():
    doc = generate_recommendations(
        _load("unestablished_clean_report.json"),
        canary_hits_doc=_load("auth_token_hits.json"),
    )
    types = [r["action_type"] for r in doc["recommendations"]]
    assert "review_auth_token_hit" in types
    assert "block_client" not in types
    rec = next(r for r in doc["recommendations"] if r["action_type"] == "review_auth_token_hit")
    assert "does NOT clear this hit" in rec["rationale"]
    assert rec["evidence_refs"]["observation_source"] == "AUTHORIZATION_TOKEN"


def test_unestablished_clean_report_must_not_recommend_blocking_or_revocation():
    doc = generate_recommendations(_load("unestablished_clean_report.json"))
    types = [r["action_type"] for r in doc["recommendations"]]
    assert types == ["monitor_only"]
    md = render_recommendations_markdown(doc)
    assert "RECOMMENDATION_ONLY" in md


def test_cli_recommend_outputs_json_and_markdown(tmp_path: Path):
    out_json = tmp_path / "rec.json"
    out_md = tmp_path / "rec.md"
    rc = main([
        "recommend",
        "--report", str(FIX / "supported_config_url_report.json"),
        "--out", str(out_json),
        "--markdown-out", str(out_md),
    ])
    assert rc == EXIT_OK
    assert json.loads(out_json.read_text())["recommendation_count"] == 3
    assert "VATA Response Recommendations" in out_md.read_text()
