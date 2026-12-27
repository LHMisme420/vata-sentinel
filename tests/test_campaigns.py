from __future__ import annotations

import json
from pathlib import Path

import pytest

from vata_sentinel.campaigns import ATTRIBUTION_DISCLAIMER, CampaignError, correlate_campaigns
from vata_sentinel.cli import EXIT_OK, main

FIX = Path(__file__).parent / "fixtures" / "campaigns"


def _load(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_correlate_campaigns_links_cross_day_clients_and_isolates_unrelated():
    res = correlate_campaigns(
        [_load("day1_requests.json"), _load("day2_requests.json")],
        [_load("campaign_hits.json")],
        min_jaccard=0.5,
        min_shared_paths=3,
    )
    assert res["total_clients_evaluated"] == 3
    assert res["campaign_count"] == 1
    # Must-not-link: 9999ffff stays unlinked
    assert res["unlinked_clients"] == ["9999ffff"]

    camp = res["campaigns"][0]
    # Must-link: 1111aaaa and 2222bbbb across Dec 22 and Dec 24
    assert camp["clients"] == ["1111aaaa", "2222bbbb"]
    assert camp["active_days"] == ["2026-12-22", "2026-12-24"]
    assert camp["evidence_basis"]["shared_path_count"] == 6
    assert camp["evidence_basis"]["mean_pairwise_jaccard"] > 0.8
    assert camp["canary_hit_ids"] == [9101, 9102]
    assert camp["attribution_disclaimer"] == ATTRIBUTION_DISCLAIMER
    assert "does not establish common operator attribution" in camp["attribution_disclaimer"]


def test_correlate_campaigns_deterministic_ids_and_threshold_validation():
    r1 = correlate_campaigns([_load("day1_requests.json"), _load("day2_requests.json")], [_load("campaign_hits.json")])
    r2 = correlate_campaigns([_load("day2_requests.json"), _load("day1_requests.json")], [_load("campaign_hits.json")])
    assert r1["campaigns"][0]["campaign_id"] == r2["campaigns"][0]["campaign_id"]

    with pytest.raises(CampaignError):
        correlate_campaigns([_load("day1_requests.json")], min_jaccard=1.5)


def test_cli_campaigns_subcommand(tmp_path: Path):
    out = tmp_path / "campaigns.json"
    rc = main([
        "campaigns",
        "--requests", str(FIX / "day1_requests.json"),
        "--requests", str(FIX / "day2_requests.json"),
        "--canary-hits", str(FIX / "campaign_hits.json"),
        "--out", str(out),
    ])
    assert rc == EXIT_OK
    doc = json.loads(out.read_text())
    assert doc["campaign_count"] == 1
    assert doc["campaigns"][0]["clients"] == ["1111aaaa", "2222bbbb"]
