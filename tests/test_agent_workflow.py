"""Tests for independent agent workflow verification. Synthetic data; keys made per test."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vata_sentinel import agent_workflow as wf
from vata_sentinel import workflow_demo
from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, EXIT_VERDICT_ABSTAINED, EXIT_VERIFICATION_FAILED, main
from vata_sentinel.reporting import generate_ed25519_keypair, sign_report, validate_report_schema

FIX = json.loads((Path(__file__).parent / "fixtures" / "agent_workflow" / "cases.json").read_text(encoding="utf-8"))
BRIEF, CHANGE = FIX["brief"], FIX["change"]


@pytest.fixture
def env():
    pairs = {r: generate_ed25519_keypair() for r in wf.ROLES}
    policy = {"schema": wf.POLICY_SCHEMA, **{r: {f"{r}-1": pairs[r][1]} for r in wf.ROLES}}
    return pairs, policy


def _obs(env, values, role="observer", revision=None):
    doc = {"schema": wf.OBSERVATION_SCHEMA, "task_id": CHANGE["task_id"], "revision": revision or CHANGE["revision"],
           "observed": values}
    return sign_report(doc, env[0][role][0], f"{role}-1")


def _verify(env, observations, change=CHANGE, brief=BRIEF):
    return wf.verify_change(env[1], brief, change, observations, env[0]["verifier"][0], "verifier-1")


@pytest.mark.parametrize("case", FIX["cases"], ids=lambda c: c["name"])
def test_fixture_cases(env, case):
    observations = [] if case["observed"] is None else [_obs(env, case["observed"], case["signer"], case.get("revision"))]
    res = _verify(env, observations)
    assert res["status"] == case["status"]
    assert res["approved"] is False
    assert validate_report_schema(res["report"]) == []


def test_engineer_cannot_drop_a_criterion(env):
    change = {**CHANGE, "claims": {"tests_passed": True}}
    res = _verify(env, [_obs(env, {"tests_passed": True})], change=change)
    assert res["status"] == wf.BLOCKED


def test_rejected_observation_is_not_ignored(env):
    good = BRIEF["acceptance_criteria"]
    res = _verify(env, [_obs(env, good), _obs(env, good, "engineer")])
    assert res["status"] == wf.BLOCKED


@pytest.mark.parametrize("role", ["observer", "verifier", "approver"])
def test_engineer_key_cannot_hold_another_role(env, role):
    policy = {**env[1], role: {"other-id": env[0]["engineer"][1]}}
    with pytest.raises(wf.WorkflowError):
        wf.load_policy(policy)


def test_engineer_cannot_be_analyst_or_verifier(env):
    with pytest.raises(wf.WorkflowError):
        _verify(env, [], brief={**BRIEF, "analyst": CHANGE["engineer"]})
    with pytest.raises(wf.WorkflowError):
        wf.verify_change(env[1], BRIEF, CHANGE, [], env[0]["engineer"][0], "engineer-1")
    with pytest.raises(wf.WorkflowError):
        wf.verify_change(env[1], BRIEF, CHANGE, [], env[0]["engineer"][0], "verifier-1")


def test_only_user_approval_of_this_change_counts(env):
    pairs, policy = env
    report = _verify(env, [_obs(env, BRIEF["acceptance_criteria"])])["report"]
    assert wf.check_approval(policy, report, None, CHANGE)["reason"] == "APPROVAL_MISSING"
    for role in ("engineer", "verifier", "observer"):
        forged = wf.sign_approval(report, role, pairs[role][0], f"{role}-1")
        assert wf.check_approval(policy, report, forged, CHANGE)["reason"] == "APPROVAL_NOT_FROM_APPROVER"
    approval = wf.sign_approval(report, "user", pairs["approver"][0], "approver-1")
    assert wf.check_approval(policy, report, approval, CHANGE)["approved"] is True
    assert wf.check_approval(policy, report, approval, {**CHANGE, "revision": "rev-0002"})["reason"] == "CHANGE_OR_POLICY_MISMATCH"
    other = _verify(env, [_obs(env, BRIEF["acceptance_criteria"])])["report"]
    assert wf.check_approval(policy, other, approval, CHANGE)["reason"] == "APPROVAL_FOR_OTHER_REPORT"


def test_blocked_change_cannot_be_approved(env):
    report = _verify(env, [])["report"]
    approval = wf.sign_approval(report, "user", env[0]["approver"][0], "approver-1")
    assert wf.check_approval(env[1], report, approval, CHANGE)["reason"] == "CHANGE_BLOCKED"


def test_cli_flow(env, tmp_path):
    pairs, policy = env

    def put(name, doc):
        p = tmp_path / name
        p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
        return str(p)

    pol, brief, change = put("policy.json", policy), put("brief.json", BRIEF), put("change.json", CHANGE)
    keys = {r: put(f"{r}.key", pairs[r][0]) for r in wf.ROLES}
    raw = put("raw.json", {"schema": wf.OBSERVATION_SCHEMA, "task_id": CHANGE["task_id"],
                           "revision": CHANGE["revision"], "observed": BRIEF["acceptance_criteria"]})
    obs, report, approval = (str(tmp_path / n) for n in ("obs.json", "report.json", "approval.json"))
    assert main(["sign-observation", raw, "--sign-key", keys["observer"], "--key-id", "observer-1", "--out", obs]) == EXIT_OK
    base = ["--policy", pol, "--change", change]
    assert main(["verify-change", *base, "--brief", brief, "--observation", obs, "--sign-key", keys["verifier"],
                 "--key-id", "verifier-1", "--out", report]) == EXIT_OK
    assert main(["check-approval", *base, "--report", report]) == EXIT_VERDICT_ABSTAINED
    assert main(["approve-change", *base, "--report", report, "--approver", "eng", "--sign-key", keys["engineer"],
                 "--key-id", "engineer-1", "--out", approval]) == EXIT_INVALID_INPUT
    assert main(["approve-change", *base, "--report", report, "--approver", "user", "--sign-key", keys["approver"],
                 "--key-id", "approver-1", "--out", approval]) == EXIT_OK
    assert main(["check-approval", *base, "--report", report, "--approval", approval]) == EXIT_OK
    assert main(["verify-change", *base, "--brief", brief, "--sign-key", keys["verifier"],
                 "--key-id", "verifier-1", "--out", report]) == EXIT_VERDICT_ABSTAINED
    assert main(["approve-change", *base, "--report", report, "--approver", "user", "--sign-key", keys["approver"],
                 "--key-id", "approver-1", "--out", approval]) == EXIT_VERIFICATION_FAILED


def test_demo_runs(tmp_path):
    assert workflow_demo.main(["--out-dir", str(tmp_path)]) == 0
    assert (tmp_path / "honest_change" / "report.json").is_file()
