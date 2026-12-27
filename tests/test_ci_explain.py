from __future__ import annotations

import json
from pathlib import Path

import pytest

from vata_sentinel.ci_explain import (
    CIAuthscanError,
    explain_authscan_diff,
    render_pr_explanation_markdown,
)
from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, EXIT_VERDICT_ABSTAINED, main

FIX = Path(__file__).parent / "fixtures" / "ci_authscan"
WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "mcp-predeploy-authscan.yml"


def _load(name: str):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_must_trigger_on_new_high_auth_regression():
    diff = explain_authscan_diff(
        _load("head_regression_report.json"),
        _load("baseline_report.json"),
        min_severity="MEDIUM",
    )
    assert diff["status"] == "REGRESSION_DETECTED"
    assert diff["counts"]["new_blocking"] == 1
    assert diff["counts"]["unchanged"] == 1
    exp = diff["new_finding_explanations"][0]
    assert exp["rule"] == "OAUTH-PKCE-1"
    assert exp["blocks_gate"] is True
    md = render_pr_explanation_markdown(diff)
    assert "OAUTH-PKCE-1" in md
    assert "REGRESSION_DETECTED" in md


def test_must_not_trigger_on_clean_or_resolved_head():
    diff = explain_authscan_diff(
        _load("head_clean_report.json"),
        _load("baseline_report.json"),
        min_severity="MEDIUM",
    )
    assert diff["status"] == "PASS"
    assert diff["counts"]["new_blocking"] == 0
    assert diff["counts"]["resolved"] == 1


def test_refuses_unauthorized_third_party_target_unless_explicitly_allowed():
    with pytest.raises(CIAuthscanError, match="neither loopback nor in --allow-host"):
        explain_authscan_diff(_load("unauthorized_target_report.json"))

    allowed = explain_authscan_diff(
        _load("unauthorized_target_report.json"),
        allowed_hosts={"unauthorized.example.com"},
    )
    assert allowed["status"] == "PASS"


def test_cli_explain_authscan_exit_codes_and_artifacts(tmp_path: Path):
    out_md = tmp_path / "summary.md"
    out_json = tmp_path / "diff.json"

    rc_reg = main([
        "explain-authscan",
        "--current", str(FIX / "head_regression_report.json"),
        "--baseline", str(FIX / "baseline_report.json"),
        "--fail-on-new",
        "--out-md", str(out_md),
        "--out-json", str(out_json),
    ])
    assert rc_reg == EXIT_VERDICT_ABSTAINED
    assert "OAUTH-PKCE-1" in out_md.read_text()

    rc_ok = main([
        "explain-authscan",
        "--current", str(FIX / "head_clean_report.json"),
        "--baseline", str(FIX / "baseline_report.json"),
        "--fail-on-new",
    ])
    assert rc_ok == EXIT_OK

    rc_unauth = main([
        "explain-authscan",
        "--current", str(FIX / "unauthorized_target_report.json"),
    ])
    assert rc_unauth == EXIT_INVALID_INPUT


def test_reusable_workflow_has_no_auto_pr_comment_and_uses_read_only_permissions():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "workflow_call:" in text
    assert "pull-requests: write" not in text
    assert "gh pr comment" not in text
    assert "GITHUB_STEP_SUMMARY" in text
    assert "actions/upload-artifact@v4" in text
