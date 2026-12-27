from __future__ import annotations

import json
from pathlib import Path

import pytest

from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, main
from vata_sentinel.detection_rules import (
    DetectionRuleError,
    approve_rule,
    backtest_rule,
    draft_rule_from_case,
    evaluate_approved_rules,
    validate_rule,
)

FIX = Path(__file__).parent / "fixtures" / "detection_rules"


def _load(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_draft_rule_from_confirmed_case_is_draft_and_backtests_cleanly():
    rule = draft_rule_from_case(
        _load("confirmed_report.json"),
        _load("confirmed_requests.json"),
        _load("confirmed_hits.json"),
    )
    assert rule["status"] == "draft"
    assert rule["approval"]["approved_by"] is None
    assert rule["match"]["require_valid_canary"] is True
    assert "decoy-mcp-json" in rule["match"]["required_surfaces"]

    bt = backtest_rule(
        rule,
        _load("backtest_requests.json"),
        _load("backtest_hits.json"),
        labels=_load("backtest_labels.json"),
    )
    assert bt["matched_clients"] == ["cccc3333"]
    assert bt["metrics"]["true_positives"] == 1
    assert bt["metrics"]["false_positives"] == 0
    assert bt["metrics"]["true_negatives"] == 2
    assert bt["metrics"]["false_negatives"] == 0
    assert bt["metrics"]["precision"] == 1.0
    assert bt["metrics"]["recall"] == 1.0


def test_draft_rule_refuses_unconfirmed_report():
    with pytest.raises(DetectionRuleError, match="no SUPPORTED"):
        draft_rule_from_case(
            _load("unconfirmed_report.json"),
            _load("confirmed_requests.json"),
            _load("confirmed_hits.json"),
        )


def test_draft_rules_never_execute_as_approved_until_explicit_approval():
    rule = draft_rule_from_case(
        _load("confirmed_report.json"),
        _load("confirmed_requests.json"),
        _load("confirmed_hits.json"),
    )
    live_before = evaluate_approved_rules([rule], _load("backtest_requests.json"), _load("backtest_hits.json"))
    assert live_before["approved_rules_executed"] == 0
    assert live_before["non_approved_rules_skipped"] == 1

    approved = approve_rule(rule, reviewer="analyst-test", note="Verified in isolated unit test")
    assert approved["status"] == "approved"
    live_after = evaluate_approved_rules([approved], _load("backtest_requests.json"), _load("backtest_hits.json"))
    assert live_after["approved_rules_executed"] == 1
    assert live_after["executed"][0]["matched_clients"] == ["cccc3333"]


def test_tampered_or_unsafe_rule_fails_closed():
    rule = draft_rule_from_case(
        _load("confirmed_report.json"),
        _load("confirmed_requests.json"),
        _load("confirmed_hits.json"),
    )
    approved = approve_rule(rule, reviewer="analyst-test")
    approved["match"]["min_request_count"] = 0
    with pytest.raises(DetectionRuleError, match="match_sha256 mismatch"):
        validate_rule(approved)

    unsafe = json.loads(json.dumps(rule))
    unsafe["match"]["python_expr"] = "__import__('os').system('id')"
    with pytest.raises(DetectionRuleError, match="Unsafe or unsupported match fields"):
        validate_rule(unsafe)


def test_cli_draft_test_approve_roundtrip(tmp_path: Path):
    rule_path = tmp_path / "draft.json"
    bt_path = tmp_path / "backtest.json"

    rc1 = main([
        "draft-rule",
        "--report", str(FIX / "confirmed_report.json"),
        "--requests", str(FIX / "confirmed_requests.json"),
        "--canary-hits", str(FIX / "confirmed_hits.json"),
        "--out", str(rule_path),
    ])
    assert rc1 == EXIT_OK
    assert json.loads(rule_path.read_text())["status"] == "draft"

    rc2 = main([
        "test-rule",
        str(rule_path),
        "--requests", str(FIX / "backtest_requests.json"),
        "--canary-hits", str(FIX / "backtest_hits.json"),
        "--labels", str(FIX / "backtest_labels.json"),
        "--out", str(bt_path),
    ])
    assert rc2 == EXIT_OK
    assert json.loads(bt_path.read_text())["matched_clients"] == ["cccc3333"]

    rc3 = main([
        "approve-rule",
        str(rule_path),
        "--reviewer", "unit-test-reviewer",
        "--note", "approved in isolated tmp_path",
    ])
    assert rc3 == EXIT_OK
    assert json.loads(rule_path.read_text())["status"] == "approved"

    rc_bad = main([
        "draft-rule",
        "--report", str(FIX / "unconfirmed_report.json"),
        "--requests", str(FIX / "confirmed_requests.json"),
        "--out", str(tmp_path / "bad.json"),
    ])
    assert rc_bad == EXIT_INVALID_INPUT
