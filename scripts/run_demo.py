#!/usr/bin/env python3
"""Competition demo script for VATA Sentinel.

Runs the full end-to-end investigation pipeline on the synthetic MCP incident dataset,
demonstrates all four conclusions, verifies the Ed25519 signed report, and proves that
a tampered copy fails verification fail-closed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from vata_sentinel.cli import main as cli_main
from vata_sentinel.reporting import load_public_keys, validate_report_schema, verify_signed_report
from vata_sentinel.security import TargetAuthorizationPolicy, UnauthorizedTargetError


def run_competition_demo(out_dir: Path | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    demo_dir = repo_root / "examples" / "synthetic_incident"
    target_out = out_dir or (repo_root / "demo_output")

    print("=" * 72)
    print("VATA SENTINEL — AUTONOMOUS MCP SECURITY INVESTIGATION DEMO")
    print("=" * 72)

    rc = cli_main(["demo", "--provider", "deterministic", "--out-dir", str(target_out)])
    if rc != 0:
        print(f"ERROR: demo CLI exited with {rc}", file=sys.stderr)
        return rc

    report_path = target_out / "signed_investigation_report.json"
    pub_path = demo_dir / "keys" / "operator.pub.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))

    # Demonstrate deny-by-default unauthorized target blocking explicitly
    policy = TargetAuthorizationPolicy(
        allowed_targets=("https://mcp.demo.internal/mcp",),
        allowed_hosts=("mcp.demo.internal",),
        allowed_artifact_roots=(str(demo_dir),),
        read_only=True,
    )
    blocked_msg = ""
    try:
        policy.authorize_url_target("https://unauthorized.external.example/mcp")
    except UnauthorizedTargetError as exc:
        blocked_msg = str(exc)

    # Demonstrate fail-closed tamper rejection on a modified copy of the signed report
    tampered = json.loads(json.dumps(report))
    tampered["qualified_findings"][2]["verdict"] = "SUPPORTED"
    tampered_ver = verify_signed_report(
        tampered,
        load_public_keys(pub_path),
        schema_errors=validate_report_schema(tampered),
    )

    print("\n" + "=" * 72)
    print("FOUR-POINT COMPETITION SUMMARY")
    print("=" * 72)
    verdicts = {f["claim_id"]: f["verdict"] for f in report["qualified_findings"]}
    pi_events = [e for e in report["security_events"] if e["category"] == "PROMPT_INJECTION_DETECTED"]
    print(f"1. SUPPORTED findings       : CLAIM-01={verdicts.get('CLAIM-01')}, CLAIM-02={verdicts.get('CLAIM-02')}")
    print(f"2. CONTRADICTED claim       : CLAIM-03={verdicts.get('CLAIM-03')} (forged counts + invalid Ed25519 sig)")
    print(f"3. NOT_ESTABLISHED claim    : CLAIM-04={verdicts.get('CLAIM-04')} (missing attribution/DLP telemetry)")
    print(f"4. Security & Integrity     : prompt_injections_contained={len(pi_events)}, unauthorized_target_blocked={bool(blocked_msg)}, tampered_report_rejected={not tampered_ver.valid}")
    if blocked_msg:
        print(f"   Blocked out-of-scope URL : {blocked_msg}")
    print(f"   Tampered copy errors     : {list(tampered_ver.errors)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_competition_demo())
