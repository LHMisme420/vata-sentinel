from __future__ import annotations

import json
from pathlib import Path

import pytest

from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, main
from vata_sentinel.feedback import FeedbackError, record_feedback, summarize_feedback

FIX = Path(__file__).parent / "fixtures" / "feedback"


def test_feedback_must_trigger_suggestion_on_high_fp_rule():
    summary = summarize_feedback(FIX / "noisy_rule_ledger.jsonl", fp_rate_threshold=0.25, min_samples=3)
    assert summary["policy"]["auto_apply_enabled"] is False
    assert summary["overall"]["true_positives"] == 2
    assert summary["overall"]["false_positives"] == 3
    assert summary["overall"]["precision"] == 0.4
    assert summary["overall"]["false_positive_rate"] == 0.6
    assert len(summary["suggested_adjustments"]) == 1
    sugg = summary["suggested_adjustments"][0]
    assert sugg["rule_id"] == "VATA-RULE-NOISY"
    assert sugg["auto_applied"] is False


def test_feedback_must_not_trigger_suggestion_on_accurate_rule():
    summary = summarize_feedback(FIX / "clean_rule_ledger.jsonl", fp_rate_threshold=0.25, min_samples=3)
    assert summary["overall"]["precision"] == 1.0
    assert summary["overall"]["false_positive_rate"] == 0.0
    assert summary["suggested_adjustments"] == []


def test_record_feedback_and_cli_roundtrip(tmp_path: Path):
    ledger = tmp_path / "feedback.jsonl"
    out = tmp_path / "summary.json"
    rc1 = main([
        "feedback-record",
        "--ledger", str(ledger),
        "--report", str(FIX / "sample_report.json"),
        "--claim-id", "C-8001",
        "--label", "true_positive",
        "--analyst", "analyst-test",
        "--rule-id", "VATA-RULE-DEMO",
        "--notes", "Confirmed in unit test",
    ])
    assert rc1 == EXIT_OK

    rc_missing = main([
        "feedback-record",
        "--ledger", str(ledger),
        "--report", str(FIX / "sample_report.json"),
        "--claim-id", "C-DOES-NOT-EXIST",
        "--label", "false_positive",
        "--analyst", "analyst-test",
    ])
    assert rc_missing == EXIT_INVALID_INPUT

    rc2 = main(["feedback-summary", "--ledger", str(ledger), "--out", str(out)])
    assert rc2 == EXIT_OK
    doc = json.loads(out.read_text())
    assert doc["overall"]["true_positives"] == 1
    assert doc["suggested_adjustments"] == []


def test_record_feedback_rejects_bad_label(tmp_path: Path):
    report = json.loads((FIX / "sample_report.json").read_text())
    with pytest.raises(FeedbackError):
        record_feedback(tmp_path / "fb.jsonl", report, claim_id="C-8001", label="bogus", analyst="analyst-a")
