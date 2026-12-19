"""CLI entry point for VATA Sentinel ('vata-sentinel')."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from vata_sentinel.llm import DeterministicDemoProvider, GrokLLMProvider
from vata_sentinel.models import InvestigationBudget, InvestigationClaim
from vata_sentinel.orchestrator import InvestigationBrief, InvestigationOrchestrator
from vata_sentinel.reporting import (
    load_public_keys,
    render_markdown_summary,
    validate_report_schema,
    verify_signed_report,
)
from vata_sentinel.security import TargetAuthorizationPolicy


def _load_manifest_and_run(
    manifest_path: Path,
    *,
    provider_name: str,
    model: str | None,
    private_key_path: Path | None,
    key_id: str | None,
    output_json: Path | None,
    output_md: Path | None,
    max_steps: int,
    max_tool_calls: int,
    max_tokens: int,
    max_wall_seconds: float,
) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_dir = manifest_path.parent.resolve()

    def _resolve_rel(p: str) -> str:
        path = Path(p)
        return str(path if path.is_absolute() else (base_dir / path).resolve())

    scope = manifest.get("authorization_scope") or {}
    roots = [_resolve_rel(r) for r in (scope.get("allowed_artifact_roots") or [str(base_dir)])]
    policy = TargetAuthorizationPolicy(
        allowed_targets=tuple(scope.get("allowed_targets") or []),
        allowed_hosts=tuple(scope.get("allowed_hosts") or []),
        allowed_artifact_roots=tuple(roots),
        allow_private_targets=bool(scope.get("allow_private_targets", False)),
        read_only=True,
        authorized_by=scope.get("authorized_by"),
        auth_basis=scope.get("auth_basis"),
        contact=scope.get("contact"),
    )

    raw_artifacts = manifest.get("artifacts") or {}
    artifacts: dict[str, Any] = {}
    if raw_artifacts.get("authscan_keys_path"):
        artifacts["authscan_keys_path"] = _resolve_rel(raw_artifacts["authscan_keys_path"])
    if raw_artifacts.get("authscan_reports"):
        artifacts["authscan_reports"] = [_resolve_rel(p) for p in raw_artifacts["authscan_reports"]]
    if raw_artifacts.get("traffic_logs"):
        artifacts["traffic_logs"] = [_resolve_rel(p) for p in raw_artifacts["traffic_logs"]]
    if raw_artifacts.get("canaries"):
        artifacts["canaries"] = [
            {
                **c,
                "token_path": _resolve_rel(c["token_path"]),
                "pub_key_path": _resolve_rel(c["pub_key_path"]),
            }
            for c in raw_artifacts["canaries"]
        ]
    if raw_artifacts.get("live_targets"):
        artifacts["live_targets"] = list(raw_artifacts["live_targets"])

    claims = [
        InvestigationClaim(
            claim_id=c["claim_id"],
            claim=c["claim"],
            claim_type=c["claim_type"],
            expected_artifact=c.get("expected_artifact"),
            parameters=c.get("parameters") or {},
        )
        for c in manifest["claims"]
    ]

    if provider_name == "grok":
        provider = GrokLLMProvider(model=model)
    else:
        provider = DeterministicDemoProvider()

    priv_b64: str | None = None
    eff_key_id = key_id
    if private_key_path:
        priv_b64 = private_key_path.read_text(encoding="utf-8").strip()
        if not eff_key_id:
            eff_key_id = "vata-sentinel-operator-1"

    orchestrator = InvestigationOrchestrator(
        llm_provider=provider,
        policy=policy,
        budget=InvestigationBudget(
            max_steps=max_steps,
            max_tool_calls=max_tool_calls,
            max_tokens=max_tokens,
            max_wall_seconds=max_wall_seconds,
        ),
    )
    result = orchestrator.run(
        InvestigationBrief(
            incident_id=manifest["incident_id"],
            summary=manifest.get("summary", ""),
            claims=claims,
            artifacts=artifacts,
        ),
        private_key_b64=priv_b64,
        key_id=eff_key_id,
    )

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(result.report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if output_md:
        output_md.parent.mkdir(parents=True, exist_ok=True)
        output_md.write_text(render_markdown_summary(result.report), encoding="utf-8")
    return result.report


def _find_demo_dir() -> Path:
    candidates = [
        Path(__file__).resolve().parents[2] / "examples" / "synthetic_incident",
        Path.cwd() / "examples" / "synthetic_incident",
    ]
    for p in candidates:
        if (p / "incident_manifest.json").is_file():
            return p
    return candidates[0]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vata-sentinel",
        description="VATA Sentinel: Autonomous AI security investigation agent for MCP security events.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    inv = sub.add_parser("investigate", help="Run an investigation from an incident manifest JSON.")
    inv.add_argument("manifest", type=Path, help="Path to incident manifest JSON.")
    inv.add_argument("--provider", choices=["deterministic", "grok"], default="deterministic")
    inv.add_argument("--model", default=None, help="Override model name (for --provider grok).")
    inv.add_argument("--sign-key", type=Path, default=None, help="Path to Ed25519 private key (.key) for signing.")
    inv.add_argument("--key-id", default=None, help="Signer key_id for operator_signature.")
    inv.add_argument("--out-json", type=Path, default=None, help="Write signed JSON report to this path.")
    inv.add_argument("--out-md", type=Path, default=None, help="Write Markdown summary to this path.")
    inv.add_argument("--max-steps", type=int, default=12)
    inv.add_argument("--max-tool-calls", type=int, default=16)
    inv.add_argument("--max-tokens", type=int, default=16000)
    inv.add_argument("--max-wall-seconds", type=float, default=120.0)

    dm = sub.add_parser("demo", help="Run the bundled synthetic MCP security incident demo.")
    dm.add_argument("--provider", choices=["deterministic", "grok"], default="deterministic")
    dm.add_argument("--out-dir", type=Path, default=Path("demo_output"), help="Directory for generated report artifacts.")

    vr = sub.add_parser("verify-report", help="Fail-closed schema, hash, and Ed25519 signature verification.")
    vr.add_argument("report", type=Path, help="Path to signed investigation report JSON.")
    vr.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")
    vr.add_argument("--schema", type=Path, default=None, help="Optional path to investigation_report.schema.json.")

    args = ap.parse_args(argv)

    if args.cmd == "investigate":
        report = _load_manifest_and_run(
            args.manifest,
            provider_name=args.provider,
            model=args.model,
            private_key_path=args.sign_key,
            key_id=args.key_id,
            output_json=args.out_json,
            output_md=args.out_md,
            max_steps=args.max_steps,
            max_tool_calls=args.max_tool_calls,
            max_tokens=args.max_tokens,
            max_wall_seconds=args.max_wall_seconds,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    if args.cmd == "demo":
        demo_dir = _find_demo_dir()
        manifest = demo_dir / "incident_manifest.json"
        priv_key = demo_dir / "keys" / "operator.key"
        pub_key = demo_dir / "keys" / "operator.pub.json"
        out_dir: Path = args.out_dir
        out_json = out_dir / "signed_investigation_report.json"
        out_md = out_dir / "investigation_summary.md"

        report = _load_manifest_and_run(
            manifest,
            provider_name=args.provider,
            model=None,
            private_key_path=priv_key,
            key_id="vata-demo-operator-1",
            output_json=out_json,
            output_md=out_md,
            max_steps=16,
            max_tool_calls=20,
            max_tokens=16000,
            max_wall_seconds=120.0,
        )
        schema_errs = validate_report_schema(report)
        ver = verify_signed_report(report, load_public_keys(pub_key), schema_errors=schema_errs)

        print(render_markdown_summary(report))
        print("=== Report Cryptographic Verification ===")
        print(json.dumps(ver.to_dict(), indent=2, sort_keys=True))
        print(f"Saved JSON report: {out_json}")
        print(f"Saved Markdown summary: {out_md}")
        return 0 if ver.valid else 20

    if args.cmd == "verify-report":
        try:
            report = json.loads(args.report.read_text(encoding="utf-8"))
            pub_keys = load_public_keys(args.pub)
        except Exception as exc:
            print(json.dumps({"valid": False, "errors": [str(exc)]}, indent=2))
            return 20
        schema_errs = validate_report_schema(report, schema_path=args.schema)
        res = verify_signed_report(report, pub_keys, schema_errors=schema_errs)
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        return 0 if res.valid else 20

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
