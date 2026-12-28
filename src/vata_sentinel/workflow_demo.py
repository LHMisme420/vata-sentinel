"""Offline synthetic demo of the research, engineering and verification workflow.

Run with: python3 -m vata_sentinel.workflow_demo

The analyst and engineer roles are simulated with fixed synthetic data. No
external agent or service is contacted. Keys are generated for each run.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from vata_sentinel import agent_workflow as wf
from vata_sentinel.reporting import generate_ed25519_keypair, sign_report

BRIEF = {
    "schema": wf.BRIEF_SCHEMA,
    "task_id": "DEMO-001",
    "analyst": "simulated-research-analyst",
    "objective": "Add a rate limit to the synthetic MCP endpoint at mcp.example.com.",
    "acceptance_criteria": {"tests_passed": True, "new_high_findings": 0, "rate_limit_enabled": True},
}
CHANGE = {
    "schema": wf.CHANGE_SCHEMA,
    "task_id": "DEMO-001",
    "engineer": "simulated-engineering-agent",
    "revision": "demo-rev-1",
    "claims": {"tests_passed": True, "new_high_findings": 0, "rate_limit_enabled": True},
}


def run(out_dir: Path | None = None) -> dict:
    pairs = {role: generate_ed25519_keypair() for role in wf.ROLES}
    policy = {"schema": wf.POLICY_SCHEMA, **{role: {f"{role}-1": pairs[role][1]} for role in wf.ROLES}}

    def observe(values: dict, role: str = "observer") -> dict:
        doc = {"schema": wf.OBSERVATION_SCHEMA, "task_id": CHANGE["task_id"], "revision": CHANGE["revision"],
               "observed": values}
        return sign_report(doc, pairs[role][0], f"{role}-1")

    good = dict(BRIEF["acceptance_criteria"])
    scenarios = {
        "honest_change": [observe(good)],
        "overstated_claim": [observe({**good, "tests_passed": False})],
        "self_attested_evidence": [observe(good, "engineer")],
    }
    summary: dict = {}
    for name, observations in scenarios.items():
        res = wf.verify_change(policy, BRIEF, CHANGE, observations, pairs["verifier"][0], "verifier-1")
        report = res["report"]
        entry = {"status": res["status"], "before_user_approval": wf.check_approval(policy, report, None, CHANGE)["reason"]}
        forged = wf.sign_approval(report, "simulated-engineering-agent", pairs["engineer"][0], "engineer-1")
        entry["engineer_self_approval"] = wf.check_approval(policy, report, forged, CHANGE)["reason"]
        approval = wf.sign_approval(report, "simulated-user", pairs["approver"][0], "approver-1")
        entry["after_user_approval"] = wf.check_approval(policy, report, approval, CHANGE)["reason"]
        summary[name] = entry
        if out_dir is not None:
            d = out_dir / name
            d.mkdir(parents=True, exist_ok=True)
            for fname, doc in (("brief.json", BRIEF), ("change.json", CHANGE), ("observation.json", observations[0]),
                               ("report.json", report), ("policy.json", policy)):
                (d / fname).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Synthetic demo of independent verification in an agent workflow.")
    ap.add_argument("--out-dir", type=Path, default=None, help="Write the synthetic inputs and signed reports here.")
    args = ap.parse_args(argv)
    print("Synthetic demo: the research analyst and engineering agent are simulated.")
    summary = run(args.out_dir)
    print(json.dumps(summary, indent=2))
    expected = {"honest_change": "APPROVED_BY_USER", "overstated_claim": "CHANGE_BLOCKED",
                "self_attested_evidence": "CHANGE_BLOCKED"}
    ok = all(summary[k]["after_user_approval"] == v for k, v in expected.items())
    ok = ok and summary["honest_change"]["engineer_self_approval"] == "APPROVAL_NOT_FROM_APPROVER"
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
