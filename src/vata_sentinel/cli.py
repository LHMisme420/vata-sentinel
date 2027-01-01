"""CLI entry point for VATA Sentinel ('vata-sentinel').

Documented Exit Codes:
  0  - Success (investigation completed / cryptographic verification passed)
  2  - CLI usage or argument error (argparse)
  4  - Action gate requires review, or strict verdict gate: claims NOT_ESTABLISHED
  5  - Strict verdict gate: one or more claims CONTRADICTED (only with --strict-exit-codes)
  10 - Invalid input, missing file, malformed JSON/manifest, or configuration error
  20 - Cryptographic signature, hash, SHA256SUMS, or JSON Schema verification failure
  30 - Security boundary violation or unexpected runtime error
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from vata_sentinel import __version__
from vata_sentinel.llm import DeterministicDemoProvider, GrokLLMProvider
from vata_sentinel.models import InvestigationBudget, InvestigationClaim
from vata_sentinel.orchestrator import InvestigationBrief, InvestigationOrchestrator
from vata_sentinel.reporting import (
    load_public_keys,
    render_markdown_summary,
    validate_report_schema,
    verify_case_bundle,
    verify_signed_report,
    write_case_bundle,
)
from vata_sentinel.resources import ResourceUnavailableError, find_demo_dir
from vata_sentinel.detection_rules import (
    DetectionRuleError,
    approve_rule,
    backtest_rule,
    draft_rule_from_case,
    load_json_file,
    save_json_file,
)
from vata_sentinel.campaigns import CampaignError, correlate_campaigns
from vata_sentinel.feedback import FeedbackError, record_feedback, summarize_feedback
from vata_sentinel.recommendations import RecommendationError, generate_recommendations, render_recommendations_markdown
from vata_sentinel.ci_explain import CIAuthscanError, explain_authscan_diff, render_pr_explanation_markdown
from vata_sentinel.security import SecurityBoundaryError, TargetAuthorizationPolicy, sanitize_sensitive_text

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_VERDICT_ABSTAINED = 4
EXIT_VERDICT_CONTRADICTED = 5
EXIT_INVALID_INPUT = 10
EXIT_VERIFICATION_FAILED = 20
EXIT_RUNTIME_ERROR = 30


class ManifestValidationError(ValueError):
    """Raised when an incident manifest or CLI configuration input is invalid."""


def _emit_cli_error(code: int, message: str) -> int:
    payload = {"ok": False, "exit_code": code, "error": sanitize_sensitive_text(message)}
    print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
    return code


def _load_manifest_and_run(
    manifest_path: Path,
    *,
    provider_name: str,
    model: str | None,
    private_key_path: Path | None,
    key_id: str | None,
    output_json: Path | None,
    output_md: Path | None,
    case_dir: Path | None,
    max_steps: int,
    max_tool_calls: int,
    max_tokens: int,
    max_wall_seconds: float,
) -> dict[str, Any]:
    if not manifest_path.is_file():
        raise ManifestValidationError(f"Incident manifest not found: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ManifestValidationError(f"Malformed JSON in manifest {manifest_path}: {exc}") from exc

    if not isinstance(manifest, dict):
        raise ManifestValidationError("Incident manifest root must be a JSON object.")
    if not manifest.get("incident_id") or not isinstance(manifest.get("incident_id"), str):
        raise ManifestValidationError("Incident manifest requires a non-empty string 'incident_id'.")
    raw_claims = manifest.get("claims")
    if not isinstance(raw_claims, list) or not raw_claims:
        raise ManifestValidationError("Incident manifest requires a non-empty list 'claims'.")

    base_dir = manifest_path.parent.resolve()

    def _resolve_rel(p: str) -> str:
        path = Path(p)
        return str(path if path.is_absolute() else (base_dir / path).resolve())

    scope = manifest.get("authorization_scope") or {}
    if not isinstance(scope, dict):
        raise ManifestValidationError("'authorization_scope' must be a JSON object.")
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
    if not isinstance(raw_artifacts, dict):
        raise ManifestValidationError("'artifacts' must be a JSON object.")
    artifacts: dict[str, Any] = {}
    if raw_artifacts.get("authscan_keys_path"):
        artifacts["authscan_keys_path"] = _resolve_rel(raw_artifacts["authscan_keys_path"])
    if raw_artifacts.get("authscan_reports"):
        artifacts["authscan_reports"] = [_resolve_rel(p) for p in raw_artifacts["authscan_reports"]]
    if raw_artifacts.get("traffic_logs"):
        artifacts["traffic_logs"] = [_resolve_rel(p) for p in raw_artifacts["traffic_logs"]]
    if raw_artifacts.get("canaries"):
        canary_list: list[dict[str, Any]] = []
        for c in raw_artifacts["canaries"]:
            if not isinstance(c, dict) or not c.get("token_path") or not c.get("pub_key_path"):
                raise ManifestValidationError(
                    "Each entry in artifacts.canaries requires 'token_path' and 'pub_key_path'."
                )
            canary_list.append(
                {
                    **c,
                    "token_path": _resolve_rel(c["token_path"]),
                    "pub_key_path": _resolve_rel(c["pub_key_path"]),
                }
            )
        artifacts["canaries"] = canary_list
    if raw_artifacts.get("d1_telemetry"):
        d1_list: list[dict[str, Any]] = []
        for item in raw_artifacts["d1_telemetry"]:
            if not isinstance(item, dict) or not item.get("requests_path") or not item.get("canary_hits_path"):
                raise ManifestValidationError(
                    "Each entry in artifacts.d1_telemetry requires 'requests_path' and 'canary_hits_path'."
                )
            resolved_item = dict(item)
            resolved_item["requests_path"] = _resolve_rel(item["requests_path"])
            resolved_item["canary_hits_path"] = _resolve_rel(item["canary_hits_path"])
            if item.get("issuing_path_manifest_path"):
                resolved_item["issuing_path_manifest_path"] = _resolve_rel(item["issuing_path_manifest_path"])
            if item.get("verify_pubkey_pem_path"):
                resolved_item["verify_pubkey_pem_path"] = _resolve_rel(item["verify_pubkey_pem_path"])
            d1_list.append(resolved_item)
        artifacts["d1_telemetry"] = d1_list
    if raw_artifacts.get("live_targets"):
        artifacts["live_targets"] = list(raw_artifacts["live_targets"])

    try:
        claims = [
            InvestigationClaim(
                claim_id=c["claim_id"],
                claim=c["claim"],
                claim_type=c["claim_type"],
                expected_artifact=c.get("expected_artifact"),
                parameters=c.get("parameters") or {},
            )
            for c in raw_claims
        ]
    except (KeyError, TypeError) as exc:
        raise ManifestValidationError(f"Malformed claim entry in manifest: {exc}") from exc

    if provider_name == "grok":
        provider = GrokLLMProvider(model=model)
    else:
        provider = DeterministicDemoProvider()

    priv_b64: str | None = None
    eff_key_id = key_id
    if private_key_path:
        if not private_key_path.is_file():
            raise ManifestValidationError(f"Signing private key file not found: {private_key_path}")
        priv_b64 = private_key_path.read_text(encoding="utf-8").strip()
        if not eff_key_id:
            eff_key_id = "vata-sentinel-operator-1"

    try:
        budget = InvestigationBudget(
            max_steps=max_steps,
            max_tool_calls=max_tool_calls,
            max_tokens=max_tokens,
            max_wall_seconds=max_wall_seconds,
        )
    except ValueError as exc:
        raise ManifestValidationError(f"Invalid execution budget: {exc}") from exc

    orchestrator = InvestigationOrchestrator(
        llm_provider=provider,
        policy=policy,
        budget=budget,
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
    if case_dir:
        write_case_bundle(result.report, case_dir)
    return result.report


def _find_demo_dir() -> Path:
    """Locate the bundled synthetic incident dataset from installed package data."""
    return find_demo_dir()


def _strict_verdict_exit_code(report: dict[str, Any]) -> int:
    verdicts = {f.get("verdict") for f in report.get("qualified_findings", [])}
    if "CONTRADICTED" in verdicts:
        return EXIT_VERDICT_CONTRADICTED
    if "NOT_ESTABLISHED" in verdicts:
        return EXIT_VERDICT_ABSTAINED
    return EXIT_OK


class _InputError(ValueError):
    """CLI input problem (missing file, malformed JSON) -> exit 10."""


def _read_json_object(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise _InputError(f"{label} not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _InputError(f"{label} unreadable: {path}: {exc}") from exc
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise _InputError(f"Malformed JSON in {label} {path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise _InputError(f"{label} root must be a JSON object: {path}")
    return obj


def _run_verify(
    *,
    report_path: Path | None,
    case_dir: Path | None,
    pub_path: Path,
    schema_path: Path | None,
) -> int:
    # 1. Required schema resource (packaged, or explicit --schema) must be present and well-formed.
    try:
        validate_report_schema({}, schema_path=schema_path)
    except ResourceUnavailableError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Report schema unavailable or malformed: {exc}")

    # 2. Trusted public key input.
    if not pub_path.is_file():
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Public key file not found: {pub_path}")
    try:
        pub_keys = load_public_keys(pub_path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Malformed or unrecognized public key file {pub_path}: {exc}")

    if case_dir is not None:
        if not case_dir.is_dir():
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Case bundle directory not found: {case_dir}")
        res = verify_case_bundle(case_dir, pub_keys, schema_path=schema_path)
        print(json.dumps(res, indent=2, sort_keys=True))
        return EXIT_OK if res["valid"] else EXIT_VERIFICATION_FAILED

    if report_path is None:
        return _emit_cli_error(EXIT_INVALID_INPUT, "Provide either a report JSON path or --case-dir.")

    try:
        report = _read_json_object(report_path, "Report file")
    except _InputError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, str(exc))

    try:
        schema_errs = validate_report_schema(report, schema_path=schema_path)
    except ResourceUnavailableError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Report schema unavailable or malformed: {exc}")
    res = verify_signed_report(report, pub_keys, schema_errors=schema_errs)
    print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
    return EXIT_OK if res.valid else EXIT_VERIFICATION_FAILED


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="vata-sentinel",
        description="VATA Sentinel: Autonomous AI security investigation agent for MCP security events.",
    )
    ap.add_argument("--version", action="version", version=f"vata-sentinel {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    inv = sub.add_parser("investigate", help="Run an investigation from an incident manifest JSON.")
    inv.add_argument("manifest", type=Path, help="Path to incident manifest JSON.")
    inv.add_argument("--provider", choices=["deterministic", "grok"], default="deterministic")
    inv.add_argument("--model", default=None, help="Override model name (for --provider grok).")
    inv.add_argument("--sign-key", type=Path, default=None, help="Path to Ed25519 private key (.key) for signing.")
    inv.add_argument("--key-id", default=None, help="Signer key_id for operator_signature.")
    inv.add_argument("--out-json", type=Path, default=None, help="Write signed JSON report to this path.")
    inv.add_argument("--out-md", type=Path, default=None, help="Write Markdown summary to this path.")
    inv.add_argument("--case-dir", type=Path, default=None, help="Write reproducible case bundle (JSON, MD, SHA256SUMS.txt).")
    inv.add_argument("--strict-exit-codes", action="store_true", help="Exit 4 on NOT_ESTABLISHED or 5 on CONTRADICTED.")
    inv.add_argument("--max-steps", type=int, default=12)
    inv.add_argument("--max-tool-calls", type=int, default=16)
    inv.add_argument("--max-tokens", type=int, default=16000)
    inv.add_argument("--max-wall-seconds", type=float, default=120.0)

    dm = sub.add_parser("demo", help="Run the bundled synthetic MCP security incident demo.")
    dm.add_argument("--provider", choices=["deterministic", "grok"], default="deterministic")
    dm.add_argument("--out-dir", type=Path, default=Path("demo_output"), help="Directory for generated report artifacts.")
    dm.add_argument("--case-dir", type=Path, default=None, help="Also write the demo result as a reproducible case bundle (JSON, MD, SHA256SUMS.txt).")

    vr = sub.add_parser("verify-report", help="Fail-closed schema, hash, and Ed25519 signature verification.")
    vr.add_argument("report", type=Path, help="Path to signed investigation report JSON.")
    vr.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")
    vr.add_argument("--schema", type=Path, default=None, help="Optional path to investigation_report.schema.json.")

    vf = sub.add_parser("verify", help="Verify a signed report JSON or reproducible --case-dir bundle.")
    vf.add_argument("report", type=Path, nargs="?", default=None, help="Path to signed investigation report JSON.")
    vf.add_argument("--case-dir", type=Path, default=None, help="Path to case bundle directory containing SHA256SUMS.txt.")
    vf.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")
    vf.add_argument("--schema", type=Path, default=None, help="Optional path to investigation_report.schema.json.")

    cp = sub.add_parser(
        "check-patched",
        help="Offline: evaluate whether an artifact contains an advisory fix (C1-C4).",
    )
    cp.add_argument("evidence", type=Path, help="Path to vata-patched-evidence-v1 JSON manifest.")
    cp.add_argument("--expected-registry", required=True, help="Independently supplied expected registry HTTPS URL.")
    cp.add_argument("--expected-repo", required=True, help="Independently supplied expected source repository HTTPS URL.")
    cp.add_argument("--advisory", type=Path, required=True, help="Path to vata-advisory-fix-v1 JSON file.")
    cp.add_argument("--min-evidence", default="E2", choices=["E1", "E2"], help="Minimum source-mapping evidence class (default E2).")

    spv = sub.add_parser(
        "sign-patched-verdict",
        help="Offline: evaluate a patched claim and write a signed vata-patched-verdict-v1 record.",
    )
    spv.add_argument("evidence", type=Path, help="Path to vata-patched-evidence-v1 JSON manifest.")
    spv.add_argument("--expected-registry", required=True, help="Expected registry HTTPS URL.")
    spv.add_argument("--expected-repo", required=True, help="Expected source repository HTTPS URL.")
    spv.add_argument("--advisory", type=Path, required=True, help="Path to vata-advisory-fix-v1 JSON file.")
    spv.add_argument("--claim", required=True, help="Claim identifier.")
    spv.add_argument("--valid-until", required=True, help="ISO-8601 UTC expiry timestamp.")
    spv.add_argument("--min-evidence", default="E2", choices=["E1", "E2"], help="Minimum source-mapping evidence class (default E2).")
    spv.add_argument("--artifact-verdict-sha256", default=None, help="Optional PR #12 artifact-verdict report_sha256 reference.")
    spv.add_argument("--sign-key", type=Path, required=True, help="Ed25519 private key (.key).")
    spv.add_argument("--key-id", required=True, help="Signer key_id.")
    spv.add_argument("--out", type=Path, required=True, help="New output path (never overwritten).")

    vpv = sub.add_parser(
        "verify-patched-verdict",
        help="Offline: verify a signed vata-patched-verdict-v1 record.",
    )
    vpv.add_argument("record", type=Path, help="Signed vata-patched-verdict-v1 JSON file.")
    vpv.add_argument("--expected-registry", required=True, help="Expected registry HTTPS URL.")
    vpv.add_argument("--expected-repo", required=True, help="Expected source repository HTTPS URL.")
    vpv.add_argument("--expected-claim", required=True, help="Expected claim identifier.")
    vpv.add_argument("--expected-advisory", required=True, help="Expected advisory identifier.")
    vpv.add_argument("--pub", type=Path, required=True, help="Trusted Ed25519 public key JSON.")
    vpv.add_argument("--artifact", type=Path, default=None, help="Optional local artifact file to re-verify SHA-256.")

    cde = sub.add_parser(
        "combine-deployment-evidence",
        help="Offline: combine an mcp-authscan report and a verified artifact/patched verdict into one signed record.",
    )
    cde.add_argument("--deployment", required=True, help="Deployment identifier.")
    cde.add_argument("--authscan-report", type=Path, required=True, help="Path to mcp-authscan JSON report.")
    cde.add_argument("--patched-verdict", type=Path, default=None, help="Signed vata-patched-verdict-v1 file.")
    cde.add_argument("--artifact-verdict", type=Path, default=None, help="Signed PR #12 vata-artifact-verdict-v1 file.")
    cde.add_argument("--artifact", type=Path, default=None, help="Local artifact file (required for --artifact-verdict; optional for --patched-verdict).")
    cde.add_argument("--assessment", type=Path, default=None, help="Local assessment file (required for --artifact-verdict).")
    cde.add_argument("--pub", type=Path, required=True, help="Trusted Ed25519 public key JSON for verifying input verdicts.")
    cde.add_argument("--expected-registry", required=True, help="Expected registry HTTPS URL.")
    cde.add_argument("--expected-repo", default=None, help="Expected source repository HTTPS URL (for --patched-verdict).")
    cde.add_argument("--expected-claim", required=True, help="Expected claim identifier.")
    cde.add_argument("--expected-advisory", default=None, help="Expected advisory identifier (for --patched-verdict).")
    cde.add_argument("--valid-until", required=True, help="ISO-8601 UTC expiry timestamp.")
    cde.add_argument("--sign-key", type=Path, required=True, help="Ed25519 private key (.key) to sign the combined pack.")
    cde.add_argument("--key-id", required=True, help="Signer key_id.")
    cde.add_argument("--out", type=Path, required=True, help="New output path (never overwritten).")

    vde = sub.add_parser(
        "verify-deployment-evidence",
        help="Offline: verify a signed vata-deployment-evidence-pack-v1 record.",
    )
    vde.add_argument("record", type=Path, help="Signed vata-deployment-evidence-pack-v1 JSON file.")
    vde.add_argument("--pub", type=Path, required=True, help="Trusted Ed25519 public key JSON.")
    vde.add_argument("--expected-deployment", default=None, help="Optional expected deployment identifier.")

    rem = sub.add_parser("verify-remediation", help="Offline: evaluate evidence-qualified remediation closure.")
    rem.add_argument("advisory", type=Path)
    rem_id = rem.add_mutually_exclusive_group(required=True)
    rem_id.add_argument("--cve-id", help="Published CVE identifier.")
    rem_id.add_argument("--ghsa-id", help="Published reviewed GitHub advisory identifier.")
    rem.add_argument("--expected-registry", required=True)
    rem.add_argument("--expected-repo", required=True)
    rem.add_argument("--deployment")
    rem.add_argument("--artifact", type=Path)
    rem.add_argument("--receipt", nargs=3, action="append", default=[], metavar=("ROLE", "RECORD", "EVIDENCE"))
    rem.add_argument("--role-key", nargs=2, action="append", default=[], metavar=("ROLE", "PUBLIC_KEYS"))

    av = sub.add_parser("sign-artifact-verdict", help="Attest an existing verdict over exact artifact and assessment bytes.")
    av.add_argument("artifact", type=Path)
    av.add_argument("assessment", type=Path)
    av.add_argument("--source-registry", required=True)
    av.add_argument("--claim", required=True)
    av.add_argument("--verdict", required=True, choices=["SUPPORTED", "CONTRADICTED", "NOT_ESTABLISHED"])
    av.add_argument("--valid-until", required=True, help="Explicit UTC expiry timestamp.")
    av.add_argument("--sign-key", type=Path, required=True)
    av.add_argument("--key-id", required=True)
    av.add_argument("--out", type=Path, required=True, help="New signed record file (never overwritten).")

    ac = sub.add_parser("verify-artifact-verdict", help="Verify applicability to exact artifact bytes, assessment, registry and claim.")
    ac.add_argument("record", type=Path)
    ac.add_argument("artifact", type=Path)
    ac.add_argument("assessment", type=Path)
    ac.add_argument("--expected-registry", required=True, help="Independently supplied exact registry URL.")
    ac.add_argument("--expected-claim", required=True, help="Independently supplied exact claim ID.")
    ac.add_argument("--pub", type=Path, required=True, help="Pinned reviewer keys.")

    gate = sub.add_parser("gate-action", help="Fail-closed pre-action evidence applicability gate.")
    gate.add_argument("alert", type=Path, help="Trusted incident scope JSON.")
    gate.add_argument("review", type=Path, help="Independently signed decision-review JSON.")
    gate.add_argument("--pub", type=Path, required=True, help="Pinned reviewer public key JSON.")
    gate.add_argument("--freshness-policy", type=Path, help="Trusted evidence freshness policy JSON.")
    gate.add_argument("--decision", required=True, choices=["CLOSE", "CONTAIN", "INVESTIGATE"])

    pq = sub.add_parser("gate-reauthorize", help="Reauthorize a decision using a fresh ML-DSA-65 review.")
    pq.add_argument("alert", type=Path, help="Trusted incident scope JSON.")
    pq.add_argument("review", type=Path, help="Fresh ML-DSA-65 signed review JSON.")
    pq.add_argument("--policy", type=Path, required=True, help="Trusted recovery epoch, pinned ML-DSA keys and freshness limits.")
    pq.add_argument("--decision", required=True, choices=["CLOSE", "CONTAIN", "INVESTIGATE"])

    init_overrides = sub.add_parser("init-override-ledger", help="Explicitly initialize single-use override state.")
    init_overrides.add_argument("ledger", type=Path)
    migration = sub.add_parser("migrate-override-ledger", help="Non-destructively upgrade existing override ledger state.")
    migration.add_argument("ledger", type=Path)
    metrics = sub.add_parser("override-metrics", help="Summarize evidence-access observations for recorded override approvals.")
    metrics.add_argument("ledger", type=Path)
    metrics.add_argument("--rapid-seconds", type=int, default=3)
    metrics.add_argument("--burst-count", type=int, default=40)
    metrics.add_argument("--burst-window-seconds", type=int, default=180)
    override = sub.add_parser("gate-override", help="Consume a single-use workflow exception without bypassing the hard action gate.")

    dr = sub.add_parser("draft-rule", help="Draft a declarative detection rule from a confirmed investigation report (status=draft).")
    dr.add_argument("--report", type=Path, required=True, help="Signed or unsigned investigation report JSON.")
    dr.add_argument("--requests", type=Path, required=True, help="Redacted requests snapshot JSON.")
    dr.add_argument("--canary-hits", type=Path, default=None, help="Optional redacted canary hits JSON.")
    dr.add_argument("--rule-id", default=None, help="Optional explicit rule ID.")
    dr.add_argument("--title", default=None, help="Optional human-readable rule title.")
    dr.add_argument("--out", type=Path, required=True, help="Output path for the drafted rule JSON.")

    tr = sub.add_parser("test-rule", help="Backtest a declarative detection rule against past traffic.")
    tr.add_argument("rule", type=Path, help="Detection rule JSON file.")
    tr.add_argument("--requests", type=Path, required=True, help="Redacted historical requests snapshot JSON.")
    tr.add_argument("--canary-hits", type=Path, default=None, help="Optional redacted canary hits JSON.")
    tr.add_argument("--labels", type=Path, default=None, help="Optional JSON mapping client_id -> bool ground truth.")
    tr.add_argument("--out", type=Path, default=None, help="Optional output path for the backtest report JSON.")

    cp = sub.add_parser("campaigns", help="Correlate clients and days into behavioral campaigns by shared request patterns.")
    cp.add_argument("--requests", type=Path, action="append", required=True, help="Redacted requests snapshot JSON (repeatable).")
    cp.add_argument("--canary-hits", type=Path, action="append", default=None, help="Optional redacted canary hits JSON (repeatable).")
    cp.add_argument("--min-jaccard", type=float, default=0.5, help="Minimum pairwise path Jaccard similarity (default 0.5).")
    cp.add_argument("--min-shared-paths", type=int, default=3, help="Minimum shared request paths to link clients (default 3).")
    cp.add_argument("--out", type=Path, default=None, help="Optional output path for campaign correlation JSON.")

    fbr = sub.add_parser("feedback-record", help="Record an analyst true_positive/false_positive/uncertain label for a finding.")
    fbr.add_argument("--ledger", type=Path, required=True, help="Append-only JSONL feedback ledger path.")
    fbr.add_argument("--report", type=Path, required=True, help="Investigation report JSON containing the claim.")
    fbr.add_argument("--claim-id", required=True, help="Claim ID (e.g. C-2745) to label.")
    fbr.add_argument("--label", required=True, choices=["true_positive", "false_positive", "uncertain"], help="Analyst verdict.")
    fbr.add_argument("--analyst", required=True, help="Analyst identifier.")
    fbr.add_argument("--rule-id", default=None, help="Optional detection rule ID associated with this finding.")
    fbr.add_argument("--notes", default="", help="Optional analyst notes.")

    fbs = sub.add_parser("feedback-summary", help="Measure accuracy from the analyst feedback ledger and suggest advisory adjustments.")
    fbs.add_argument("--ledger", type=Path, required=True, help="Append-only JSONL feedback ledger path.")
    fbs.add_argument("--fp-rate-threshold", type=float, default=0.25, help="False-positive rate threshold for suggestions (default 0.25).")
    fbs.add_argument("--min-samples", type=int, default=3, help="Minimum decided labels per rule before suggesting changes (default 3).")
    fbs.add_argument("--out", type=Path, default=None, help="Optional output path for summary JSON.")

    rcmd = sub.add_parser("recommend", help="Generate advisory, evidence-backed response recommendations (never executes actions).")
    rcmd.add_argument("--report", type=Path, required=True, help="Signed or unsigned investigation report JSON.")
    rcmd.add_argument("--canary-hits", type=Path, default=None, help="Optional redacted canary hits JSON (flags AUTHORIZATION_TOKEN hits).")
    rcmd.add_argument("--campaigns", type=Path, default=None, help="Optional campaign correlation JSON.")
    rcmd.add_argument("--out", type=Path, default=None, help="Optional output path for recommendations JSON.")
    rcmd.add_argument("--markdown-out", type=Path, default=None, help="Optional output path for recommendations Markdown.")

    sb = sub.add_parser(
        "verify-skill-bundle",
        help="Read-only check that a skill bundle matches its trusted signed manifest (provenance only).",
    )
    sb.add_argument("bundle", type=Path, help="Path to the skill bundle directory.")
    sb.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")

    def _skills_sh_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("skill", help="GitHub-hosted skills.sh skill as owner/repo/slug or its skills.sh URL.")
        p.add_argument("--github-auth", action="store_true",
                       help="Send GITHUB_TOKEN (or GH_TOKEN) from the environment to api.github.com only.")

    si = sub.add_parser("inspect-skills-sh",
                        help="Read-only view of advisory skills.sh audits and the skill's GitHub files.")
    _skills_sh_common(si)
    si.add_argument("--ref", default="HEAD", help="Git ref or commit to inspect (default HEAD).")
    si.add_argument("--skill-path", default=None, help="Repository path of the skill folder, if discovery is ambiguous.")
    si.add_argument("--scope", default="folder", choices=["folder", "skill-file"],
                    help="Files covered; skill-file is only for repository-root skills.")

    sr = sub.add_parser("record-skills-sh-audit",
                        help="Sign an operator-attested audit record for one exact commit of a skills.sh skill.")
    _skills_sh_common(sr)
    sr.add_argument("--commit", required=True, help="Full 40-character commit SHA that was audited.")
    sr.add_argument("--auditor", required=True, help="Who performed the audit.")
    sr.add_argument("--result", required=True, choices=["pass", "warn", "fail"], help="Audit result.")
    sr.add_argument("--audited-at", default=None, help="Audit timestamp (default: now, UTC).")
    sr.add_argument("--note", default="", help="Optional audit note.")
    sr.add_argument("--skill-path", default=None, help="Repository path of the skill folder, if discovery is ambiguous.")
    sr.add_argument("--scope", default="folder", choices=["folder", "skill-file"],
                    help="Files covered; skill-file is only for repository-root skills.")
    sr.add_argument("--with-marketplace", action="store_true", help="Attach advisory skills.sh observations to the record.")
    sr.add_argument("--sign-key", type=Path, required=True, help="Path to Ed25519 private key (.key).")
    sr.add_argument("--key-id", required=True, help="Signer key_id.")
    sr.add_argument("--out", type=Path, required=True, help="New file for the signed record (never overwritten).")

    sv = sub.add_parser("verify-skills-sh",
                        help="Read-only pre-run check that a skills.sh skill matches its signed audit record.")
    _skills_sh_common(sv)
    sv.add_argument("--record", type=Path, default=None, help="Signed audit record. Missing means NOT_ESTABLISHED.")
    sv.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")
    cand = sv.add_mutually_exclusive_group()
    cand.add_argument("--skill-dir", type=Path, default=None, help="Check this local installed skill directory.")
    cand.add_argument("--ref", default=None, help="Check the GitHub files at this ref (default HEAD).")
    sv.add_argument("--with-marketplace", action="store_true",
                    help="Also report advisory skills.sh data; it never changes the verdict.")

    sd = sub.add_parser("diff-skills-sh",
                        help="Read-only line-by-line diff between a reviewed skills.sh skill and its current files.")
    _skills_sh_common(sd)
    sd.add_argument("--record", type=Path, default=None, help="Signed audit record. Missing means NOT_ESTABLISHED.")
    sd.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")
    dcand = sd.add_mutually_exclusive_group()
    dcand.add_argument("--skill-dir", type=Path, default=None, help="Compare this local installed skill directory.")
    dcand.add_argument("--ref", default=None, help="Compare the GitHub files at this ref (default HEAD).")
    sd.add_argument("--reviewed-dir", type=Path, default=None,
                    help="Local copy of the reviewed files. Each file must match the signed record.")
    sd.add_argument("--context", type=int, default=3, help="Lines of context around changes (0-50, default 3).")
    sd.add_argument("--format", choices=["json", "text"], default="json", help="Output format (default json).")

    ac_rec = sub.add_parser(
        "record-agent-config",
        help="Offline: sign reviewed SHA-256 digests of caller-specified agent config files (never stores contents).",
    )
    ac_rec.add_argument("--root", type=Path, required=True, help="Root directory containing the agent config files.")
    ac_rec.add_argument("--profile", required=True, help="Operator profile label for this config set.")
    ac_rec.add_argument("--file", action="append", default=[], help="Relative config file path to pin (repeatable).")
    ac_rec.add_argument("--dir", action="append", default=[], help="Relative config directory to watch for added files (repeatable).")
    ac_rec.add_argument("--reviewer", required=True, help="Reviewer name or identifier.")
    ac_rec.add_argument("--result", default="pass", choices=["pass", "warn", "fail"], help="Review result (default pass).")
    ac_rec.add_argument("--note", default="", help="Optional review note (never put secrets here).")
    ac_rec.add_argument("--sign-key", type=Path, required=True, help="Path to Ed25519 private key (.key).")
    ac_rec.add_argument("--key-id", required=True, help="Signer key_id.")
    ac_rec.add_argument("--out", type=Path, required=True, help="New file for the signed record (never overwritten).")

    ac_ver = sub.add_parser(
        "verify-agent-config",
        help="Offline, read-only check that agent config files match a signed review record.",
    )
    ac_ver.add_argument("--root", type=Path, required=True, help="Root directory containing the agent config files.")
    ac_ver.add_argument("--record", type=Path, default=None, help="Signed agent config record. Missing means NOT_ESTABLISHED.")
    ac_ver.add_argument("--pub", type=Path, required=True, help="Path to trusted Ed25519 public key JSON.")
    ac_ver.add_argument("--expected-profile", default=None, help="Optional expected profile label.")
    ac_ver.add_argument("--file", action="append", default=[], help="Optional extra relative config file path to check as potential addition.")

    ea = sub.add_parser("explain-authscan", help="Diff mcp-authscan reports and explain new authentication issues for CI/PR review.")
    ea.add_argument("--current", type=Path, required=True, help="Current (head) mcp-authscan JSON report.")
    ea.add_argument("--baseline", type=Path, default=None, help="Optional baseline mcp-authscan JSON report.")
    ea.add_argument("--allow-host", action="append", default=None, help="Explicitly authorized non-loopback target hostname (repeatable).")
    ea.add_argument("--min-severity", default="MEDIUM", choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"], help="Minimum severity to flag as blocking (default MEDIUM).")
    ea.add_argument("--fail-on-new", action="store_true", help="Exit with code 4 when new blocking findings are detected.")
    ea.add_argument("--out-json", type=Path, default=None, help="Optional output path for diff JSON.")
    ea.add_argument("--out-md", type=Path, default=None, help="Optional output path for PR-ready Markdown explanation.")
    ea.add_argument("--out-sarif", type=Path, default=None, help="Optional output path for a SARIF 2.1.0 view of new findings.")

    kg = sub.add_parser("keygen", help="Create a new Ed25519 signing key and matching public keyring file.")
    kg.add_argument("--out-dir", type=Path, required=True, help="Directory for operator.key and operator.pub.json.")
    kg.add_argument("--key-id", required=True, help="Identifier for the new key.")

    xd = sub.add_parser("export-demo", help="Copy the bundled synthetic incident dataset to a new directory.")
    xd.add_argument("--out-dir", type=Path, required=True, help="New or empty directory for the dataset.")

    xs = sub.add_parser("export-sarif", help="Export an investigation report or explain-authscan diff as SARIF 2.1.0.")
    xs.add_argument("document", type=Path, help="Investigation report or explain-authscan diff JSON.")
    xs.add_argument("--out", type=Path, required=True, help="Output path for the SARIF file.")

    wv = sub.add_parser("verify-change", help="Independently verify an engineering agent's change against a brief.")
    wv.add_argument("--policy", type=Path, required=True, help="Operator-held workflow key policy JSON.")
    wv.add_argument("--brief", type=Path, required=True, help="Research brief JSON with acceptance criteria.")
    wv.add_argument("--change", type=Path, required=True, help="Proposed change JSON with the engineer's claims.")
    wv.add_argument("--observation", type=Path, action="append", default=[], help="Signed observer measurement JSON (repeatable).")
    wv.add_argument("--sign-key", type=Path, required=True, help="Verifier Ed25519 private key.")
    wv.add_argument("--key-id", required=True, help="Verifier key_id.")
    wv.add_argument("--out", type=Path, required=True, help="Output path for the signed verification report.")

    wo = sub.add_parser("sign-observation", help="Sign an observer's measurement of a change.")
    wo.add_argument("observation", type=Path, help="Unsigned observation JSON.")
    wo.add_argument("--sign-key", type=Path, required=True, help="Observer Ed25519 private key.")
    wo.add_argument("--key-id", required=True, help="Observer key_id.")
    wo.add_argument("--out", type=Path, required=True, help="Output path for the signed observation.")

    wa = sub.add_parser("approve-change", help="Sign the human approver's approval of a verified change.")
    wa.add_argument("--policy", type=Path, required=True, help="Operator-held workflow key policy JSON.")
    wa.add_argument("--report", type=Path, required=True, help="Verification report from verify-change.")
    wa.add_argument("--change", type=Path, required=True, help="The change being approved.")
    wa.add_argument("--approver", required=True, help="Name of the person approving.")
    wa.add_argument("--sign-key", type=Path, required=True, help="Approver Ed25519 private key.")
    wa.add_argument("--key-id", required=True, help="Approver key_id.")
    wa.add_argument("--out", type=Path, required=True, help="Output path for the signed approval.")

    wc = sub.add_parser("check-approval", help="Check that the human approver approved this exact verified change.")
    wc.add_argument("--policy", type=Path, required=True, help="Operator-held workflow key policy JSON.")
    wc.add_argument("--report", type=Path, required=True, help="Verification report from verify-change.")
    wc.add_argument("--change", type=Path, required=True, help="The change to release.")
    wc.add_argument("--approval", type=Path, default=None, help="Signed approval. Missing means not approved.")

    ar = sub.add_parser("approve-rule", help="Explicitly approve or reject a drafted detection rule.")
    ar.add_argument("rule", type=Path, help="Drafted detection rule JSON file.")
    ar.add_argument("--reviewer", required=True, help="Name or identifier of the human reviewer.")
    ar.add_argument("--note", default=None, help="Optional review note.")
    ar.add_argument("--reject", action="store_true", help="Mark the rule as rejected instead of approved.")
    ar.add_argument("--out", type=Path, default=None, help="Optional output path (defaults to updating rule file in place).")
    for name in ("alert", "review", "grant", "evidence"):
        override.add_argument(name, type=Path)
    for name in ("pub", "override-pub", "access-pub", "ledger"):
        override.add_argument("--" + name, type=Path, required=True)
    override.add_argument("--access", type=Path)
    override.add_argument("--freshness-policy", type=Path, help="Trusted evidence freshness policy JSON.")
    override.add_argument("--decision", required=True, choices=["CLOSE", "CONTAIN"])

    args = ap.parse_args(argv)

    if args.cmd in ("check-patched", "sign-patched-verdict", "verify-patched-verdict"):
        from vata_sentinel.patched_verification import (
            evaluate_patched_claim,
            read_strict_json,
            sign_patched_verdict,
            verify_patched_verdict,
        )

        try:
            if args.cmd == "check-patched":
                res = evaluate_patched_claim(
                    args.evidence,
                    args.advisory,
                    expected_registry=args.expected_registry,
                    expected_repo=args.expected_repo,
                    min_evidence=args.min_evidence,
                )
                print(json.dumps(res, indent=2, sort_keys=True))
                return {
                    "PATCHED_SUPPORTED": EXIT_OK,
                    "PATCHED_CONTRADICTED": EXIT_VERDICT_CONTRADICTED,
                    "UNKNOWN": EXIT_VERDICT_ABSTAINED,
                }[res["patched_verdict"]]
            if args.cmd == "sign-patched-verdict":
                res = evaluate_patched_claim(
                    args.evidence,
                    args.advisory,
                    expected_registry=args.expected_registry,
                    expected_repo=args.expected_repo,
                    min_evidence=args.min_evidence,
                )
                record = sign_patched_verdict(
                    res,
                    claim=args.claim,
                    valid_until=args.valid_until,
                    private_key_b64=args.sign_key.read_text(encoding="utf-8").strip(),
                    key_id=args.key_id,
                    artifact_verdict_sha256=args.artifact_verdict_sha256,
                )
                with args.out.open("x", encoding="utf-8") as out:
                    out.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
                print(json.dumps({"record_sha256": record["report_sha256"], "patched_verdict": record["patched_verdict"]}))
                return EXIT_OK
            result = verify_patched_verdict(
                read_strict_json(args.record),
                expected_registry=args.expected_registry,
                expected_repo=args.expected_repo,
                expected_claim=args.expected_claim,
                expected_advisory=args.expected_advisory,
                trusted_public_keys=load_public_keys(args.pub),
                artifact_path=args.artifact,
            )
        except (OSError, ValueError, TypeError, OverflowError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid patched-verification input or output.")
        print(json.dumps(result, indent=2, sort_keys=True))
        if result["binding_verdict"] == "CONTRADICTED":
            return EXIT_VERDICT_CONTRADICTED
        if result["binding_verdict"] != "SUPPORTED":
            return EXIT_VERDICT_ABSTAINED
        return {
            "PATCHED_SUPPORTED": EXIT_OK,
            "PATCHED_CONTRADICTED": EXIT_VERDICT_CONTRADICTED,
            "UNKNOWN": EXIT_VERDICT_ABSTAINED,
        }[result["patched_verdict"]]

    if args.cmd in ("combine-deployment-evidence", "verify-deployment-evidence"):
        from vata_sentinel.deployment_evidence import combine_deployment_evidence, verify_deployment_evidence
        from vata_sentinel.patched_verification import read_strict_json

        try:
            if args.cmd == "combine-deployment-evidence":
                rec = combine_deployment_evidence(
                    deployment_id=args.deployment,
                    authscan_report_path=args.authscan_report,
                    trusted_public_keys=load_public_keys(args.pub),
                    expected_registry=args.expected_registry,
                    expected_claim=args.expected_claim,
                    valid_until=args.valid_until,
                    private_key_b64=args.sign_key.read_text(encoding="utf-8").strip(),
                    key_id=args.key_id,
                    patched_verdict_path=args.patched_verdict,
                    expected_repo=args.expected_repo,
                    expected_advisory=args.expected_advisory,
                    artifact_verdict_path=args.artifact_verdict,
                    artifact_path=args.artifact,
                    assessment_path=args.assessment,
                )
                with args.out.open("x", encoding="utf-8") as out:
                    out.write(json.dumps(rec, indent=2, sort_keys=True) + "\n")
                print(json.dumps({"record_sha256": rec["report_sha256"], "deployment_verdict": rec["deployment_verdict"]}))
                return EXIT_OK
            result = verify_deployment_evidence(
                read_strict_json(args.record),
                load_public_keys(args.pub),
                expected_deployment=args.expected_deployment,
            )
        except (OSError, ValueError, TypeError, OverflowError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid deployment-evidence input or output.")
        print(json.dumps(result, indent=2, sort_keys=True))
        if result["binding_verdict"] != "SUPPORTED":
            return EXIT_VERDICT_ABSTAINED
        return {
            "SUPPORTED": EXIT_OK,
            "CONTRADICTED": EXIT_VERDICT_CONTRADICTED,
            "NOT_ESTABLISHED": EXIT_VERDICT_ABSTAINED,
        }[result["deployment_verdict"]]

    if args.cmd == "verify-remediation":
        from vata_sentinel.remediation import evaluate_remediation

        try:
            receipts = {role: (Path(record), Path(evidence)) for role, record, evidence in args.receipt}
            keys = {role: load_public_keys(Path(path)) for role, path in args.role_key}
            if len(receipts) != len(args.receipt) or len(keys) != len(args.role_key):
                raise ValueError("Duplicate role")
            result = evaluate_remediation(args.advisory, cve_id=args.cve_id, ghsa_id=args.ghsa_id,
                registry=args.expected_registry, repo=args.expected_repo,
                deployment=args.deployment, artifact=args.artifact, receipts=receipts, keys=keys)
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid remediation input.")
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"SUPPORTED": EXIT_OK, "CONTRADICTED": EXIT_VERDICT_CONTRADICTED,
                "NOT_ESTABLISHED": EXIT_VERDICT_ABSTAINED}[result["remediation_verdict"]]

    if args.cmd in ("sign-artifact-verdict", "verify-artifact-verdict"):
        from vata_sentinel.applicability import read_gate_json
        from vata_sentinel.artifact_verdict import sign_artifact_verdict, verify_artifact_verdict

        try:
            if args.cmd == "sign-artifact-verdict":
                record = sign_artifact_verdict(
                    args.artifact, args.assessment, source_registry=args.source_registry,
                    claim=args.claim, verdict=args.verdict, valid_until=args.valid_until,
                    private_key_b64=args.sign_key.read_text(encoding="utf-8").strip(),
                    key_id=args.key_id,
                )
                with args.out.open("x", encoding="utf-8") as out:
                    out.write(json.dumps(record, indent=2, sort_keys=True) + "\n")
                print(json.dumps({"record_sha256": record["report_sha256"]}))
                return EXIT_OK
            result = verify_artifact_verdict(
                read_gate_json(args.record), args.artifact, args.assessment,
                expected_registry=args.expected_registry, expected_claim=args.expected_claim,
                trusted_public_keys=load_public_keys(args.pub),
            )
        except (OSError, ValueError, TypeError, OverflowError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid artifact-verdict input or output.")
        print(json.dumps(result, indent=2, sort_keys=True))
        if result["binding_verdict"] == "CONTRADICTED":
            return EXIT_VERDICT_CONTRADICTED
        if result["binding_verdict"] != "SUPPORTED":
            return EXIT_VERDICT_ABSTAINED
        return {"SUPPORTED": EXIT_OK, "CONTRADICTED": EXIT_VERDICT_CONTRADICTED,
                "NOT_ESTABLISHED": EXIT_VERDICT_ABSTAINED}[result["attested_verdict"]]

    if args.cmd in ("init-override-ledger", "migrate-override-ledger", "override-metrics", "gate-override"):
        from vata_sentinel.applicability import read_gate_json
        from vata_sentinel.overrides import initialize_ledger, migrate_ledger, override_metrics, evaluate_override
        from hashlib import sha256
        if args.cmd == "init-override-ledger":
            initialize_ledger(args.ledger)
            print(json.dumps({"initialized": True}))
            return EXIT_OK
        if args.cmd == "migrate-override-ledger":
            migrate_ledger(args.ledger)
            print(json.dumps({"ledger_schema_version": 2}))
            return EXIT_OK
        if args.cmd == "override-metrics":
            print(json.dumps(override_metrics(args.ledger, rapid_seconds=args.rapid_seconds,
                burst_count=args.burst_count, burst_window_seconds=args.burst_window_seconds), indent=2, sort_keys=True))
            return EXIT_OK
        try:
            freshness_policy = read_gate_json(args.freshness_policy) if args.freshness_policy else None
        except (OSError, ValueError, TypeError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid freshness policy file.")
        digest = sha256()
        with args.evidence.open("rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
        result = evaluate_override(
            read_gate_json(args.alert), read_gate_json(args.review), args.decision,
            read_gate_json(args.grant), read_gate_json(args.access) if args.access else None,
            digest.hexdigest(), read_gate_json(args.pub), read_gate_json(args.override_pub),
            read_gate_json(args.access_pub), args.ledger,
            freshness_policy=freshness_policy,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"ALLOW": EXIT_OK, "REVIEW_REQUIRED": EXIT_VERDICT_ABSTAINED,
                "INVALID_INPUT": EXIT_INVALID_INPUT, "VERIFICATION_FAILED": EXIT_VERIFICATION_FAILED,
                "LEDGER_ERROR": EXIT_RUNTIME_ERROR}[result["status"]]


    if args.cmd == "gate-reauthorize":
        from vata_sentinel.applicability import read_gate_json
        from vata_sentinel.reauthorization import evaluate_reauthorization

        try:
            result = evaluate_reauthorization(
                read_gate_json(args.alert), read_gate_json(args.review),
                args.decision, read_gate_json(args.policy))
        except (OSError, ValueError, TypeError, OverflowError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid reauthorization input.")
        print(json.dumps(result, indent=2, sort_keys=True))
        return {"ALLOW": EXIT_OK, "REVIEW_REQUIRED": EXIT_VERDICT_ABSTAINED,
                "INVALID_INPUT": EXIT_INVALID_INPUT,
                "VERIFICATION_FAILED": EXIT_VERIFICATION_FAILED}[result["status"]]

    if args.cmd == "gate-action":
        from vata_sentinel.applicability import evaluate_action, read_gate_json

        try:
            alert = read_gate_json(args.alert)
            review = read_gate_json(args.review)
            # A single read of the configured pinned keyring, never an embedded key.
            keys = read_gate_json(args.pub)
            freshness_policy = read_gate_json(args.freshness_policy) if args.freshness_policy else None
            if not keys or not all(isinstance(v, str) and v for v in keys.values()):
                raise ValueError("Expected reviewer key_id to raw public key map")
        except (OSError, ValueError, TypeError):
            return _emit_cli_error(EXIT_INVALID_INPUT, "Invalid gate input or reviewer key file.")
        result = evaluate_action(alert, review, args.decision, keys, freshness_policy=freshness_policy)
        print(json.dumps(result, indent=2, sort_keys=True))
        return {
            "ALLOW": EXIT_OK,
            "REVIEW_REQUIRED": EXIT_VERDICT_ABSTAINED,
            "INVALID_INPUT": EXIT_INVALID_INPUT,
            "VERIFICATION_FAILED": EXIT_VERIFICATION_FAILED,
        }[result["status"]]


    if args.cmd == "investigate":
        try:
            report = _load_manifest_and_run(
                args.manifest,
                provider_name=args.provider,
                model=args.model,
                private_key_path=args.sign_key,
                key_id=args.key_id,
                output_json=args.out_json,
                output_md=args.out_md,
                case_dir=args.case_dir,
                max_steps=args.max_steps,
                max_tool_calls=args.max_tool_calls,
                max_tokens=args.max_tokens,
                max_wall_seconds=args.max_wall_seconds,
            )
        except ManifestValidationError as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, str(exc))
        except ResourceUnavailableError as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Required resource unavailable or malformed: {exc}")
        except SecurityBoundaryError as exc:
            return _emit_cli_error(EXIT_RUNTIME_ERROR, f"Security boundary error: {exc}")
        except Exception as exc:
            return _emit_cli_error(EXIT_RUNTIME_ERROR, f"Investigation failed: {exc}")
        print(json.dumps(report, indent=2, sort_keys=True))
        return _strict_verdict_exit_code(report) if args.strict_exit_codes else EXIT_OK

    if args.cmd == "demo":
        try:
            demo_dir = _find_demo_dir()
            manifest = demo_dir / "incident_manifest.json"
            priv_key = demo_dir / "keys" / "operator.key"
            pub_key = demo_dir / "keys" / "operator.pub.json"
            for required in (manifest, priv_key, pub_key):
                if not required.is_file():
                    raise ResourceUnavailableError(f"Bundled demo resource missing: {required.name}")
            out_dir = Path(args.case_dir) if args.case_dir is not None and args.out_dir == Path("demo_output") else Path(args.out_dir)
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
                case_dir=args.case_dir,
                max_steps=16,
                max_tool_calls=20,
                max_tokens=16000,
                max_wall_seconds=120.0,
            )
            schema_errs = validate_report_schema(report)
            ver = verify_signed_report(report, load_public_keys(pub_key), schema_errors=schema_errs)
        except ManifestValidationError as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, str(exc))
        except ResourceUnavailableError as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Required resource unavailable or malformed: {exc}")
        except Exception as exc:
            return _emit_cli_error(EXIT_RUNTIME_ERROR, f"Demo failed: {exc}")

        print(render_markdown_summary(report))
        print("=== Report Cryptographic Verification ===")
        print(json.dumps(ver.to_dict(), indent=2, sort_keys=True))
        print(f"Saved JSON report: {out_json}")
        print(f"Saved Markdown summary: {out_md}")
        if args.case_dir is not None:
            print(f"Saved case bundle: {args.case_dir}")
        return EXIT_OK if ver.valid else EXIT_VERIFICATION_FAILED

    if args.cmd == "verify-report":
        return _run_verify(
            report_path=args.report,
            case_dir=None,
            pub_path=args.pub,
            schema_path=args.schema,
        )

    if args.cmd == "verify":
        return _run_verify(
            report_path=args.report,
            case_dir=args.case_dir,
            pub_path=args.pub,
            schema_path=args.schema,
        )

    if args.cmd == "draft-rule":
        try:
            report_doc = load_json_file(args.report)
            req_doc = load_json_file(args.requests)
            hits_doc = load_json_file(args.canary_hits) if args.canary_hits else None
            rule = draft_rule_from_case(
                report_doc,
                req_doc,
                hits_doc,
                rule_id=args.rule_id,
                title=args.title,
            )
            save_json_file(args.out, rule)
        except (DetectionRuleError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Rule drafting failed: {exc}")
        print(json.dumps(rule, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "test-rule":
        try:
            rule_doc = load_json_file(args.rule)
            req_doc = load_json_file(args.requests)
            hits_doc = load_json_file(args.canary_hits) if args.canary_hits else None
            labels_doc = load_json_file(args.labels) if args.labels else None
            result = backtest_rule(rule_doc, req_doc, hits_doc, labels=labels_doc)
            if args.out is not None:
                save_json_file(args.out, result)
        except (DetectionRuleError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Rule backtest failed: {exc}")
        print(json.dumps(result, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "approve-rule":
        try:
            rule_doc = load_json_file(args.rule)
            updated = approve_rule(rule_doc, reviewer=args.reviewer, note=args.note, reject=args.reject)
            out_path = args.out or args.rule
            save_json_file(out_path, updated)
        except (DetectionRuleError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Rule approval failed: {exc}")
        print(json.dumps(updated, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "campaigns":
        try:
            req_docs = [load_json_file(p) for p in args.requests]
            hit_docs = [load_json_file(p) for p in (args.canary_hits or [])]
            result = correlate_campaigns(
                req_docs,
                hit_docs,
                min_jaccard=args.min_jaccard,
                min_shared_paths=args.min_shared_paths,
            )
            if args.out is not None:
                save_json_file(args.out, result)
        except (CampaignError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Campaign correlation failed: {exc}")
        print(json.dumps(result, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "feedback-record":
        try:
            report_doc = load_json_file(args.report)
            entry = record_feedback(
                args.ledger,
                report_doc,
                claim_id=args.claim_id,
                label=args.label,
                analyst=args.analyst,
                rule_id=args.rule_id,
                notes=args.notes,
            )
        except (FeedbackError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Feedback recording failed: {exc}")
        print(json.dumps(entry, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "feedback-summary":
        try:
            summary = summarize_feedback(
                args.ledger,
                fp_rate_threshold=args.fp_rate_threshold,
                min_samples=args.min_samples,
            )
            if args.out is not None:
                save_json_file(args.out, summary)
        except (FeedbackError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Feedback summary failed: {exc}")
        print(json.dumps(summary, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "recommend":
        try:
            report_doc = load_json_file(args.report)
            hits_doc = load_json_file(args.canary_hits) if args.canary_hits else None
            camp_doc = load_json_file(args.campaigns) if args.campaigns else None
            rec_doc = generate_recommendations(report_doc, canary_hits_doc=hits_doc, campaigns_doc=camp_doc)
            if args.out is not None:
                save_json_file(args.out, rec_doc)
            if args.markdown_out is not None:
                args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
                args.markdown_out.write_text(render_recommendations_markdown(rec_doc), encoding="utf-8")
        except (RecommendationError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Recommendation generation failed: {exc}")
        print(json.dumps(rec_doc, indent=2, sort_keys=True))
        return EXIT_OK

    if args.cmd == "verify-skill-bundle":
        from vata_sentinel.skill_provenance import check_skill_bundle

        if not args.pub.is_file():
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Public key file not found: {args.pub}")
        try:
            keys = load_public_keys(args.pub)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Malformed or unrecognized public key file {args.pub}: {exc}")
        if not args.bundle.is_dir():
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Skill bundle directory not found: {args.bundle}")
        res = check_skill_bundle(args.bundle, keys)
        print(json.dumps(res, indent=2, sort_keys=True))
        return {"SUPPORTED": EXIT_OK, "CONTRADICTED": EXIT_VERDICT_CONTRADICTED}.get(
            res["verdict"], EXIT_VERDICT_ABSTAINED
        )

    if args.cmd in ("inspect-skills-sh", "record-skills-sh-audit", "verify-skills-sh", "diff-skills-sh"):
        return _run_skills_sh(args)

    if args.cmd in ("record-agent-config", "verify-agent-config"):
        from vata_sentinel import agent_config

        if args.cmd == "record-agent-config":
            try:
                rec = agent_config.build_config_record(
                    args.root,
                    profile=args.profile,
                    files=args.file,
                    dirs=args.dir,
                    reviewer=args.reviewer,
                    result=args.result,
                    note=args.note,
                )
                signed = agent_config.sign_config_record(
                    rec,
                    args.sign_key.read_text(encoding="utf-8").strip(),
                    args.key_id,
                )
                with args.out.open("x", encoding="utf-8") as out:
                    out.write(json.dumps(signed, indent=2, sort_keys=True) + "\n")
            except (agent_config.AgentConfigError, OSError, ValueError) as exc:
                return _emit_cli_error(EXIT_INVALID_INPUT, f"Agent config record failed: {exc}")
            print(json.dumps({"profile": rec["profile"], "file_count": len(rec["files"]), "key_id": args.key_id}))
            return EXIT_OK

        if not args.pub.is_file():
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Public key file not found: {args.pub}")
        try:
            keys = load_public_keys(args.pub)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Malformed or unrecognized public key file {args.pub}: {exc}")
        res = agent_config.verify_agent_config(
            args.root,
            args.record,
            keys,
            expected_profile=args.expected_profile,
            extra_files=args.file,
        )
        print(json.dumps(res, indent=2, sort_keys=True))
        return {"SUPPORTED": EXIT_OK, "CONTRADICTED": EXIT_VERDICT_CONTRADICTED}.get(
            res["verdict"], EXIT_VERDICT_ABSTAINED
        )


    if args.cmd == "explain-authscan":
        try:
            cur_doc = load_json_file(args.current)
            base_doc = load_json_file(args.baseline) if args.baseline else None
            diff_doc = explain_authscan_diff(
                cur_doc,
                base_doc,
                min_severity=args.min_severity,
                allowed_hosts=set(args.allow_host or []),
            )
            if args.out_json is not None:
                save_json_file(args.out_json, diff_doc)
            if args.out_md is not None:
                args.out_md.parent.mkdir(parents=True, exist_ok=True)
                args.out_md.write_text(render_pr_explanation_markdown(diff_doc), encoding="utf-8")
            if args.out_sarif is not None:
                from vata_sentinel.reporting.sarif import authscan_diff_to_sarif

                save_json_file(args.out_sarif, authscan_diff_to_sarif(diff_doc, cur_doc, base_doc))
        except (CIAuthscanError, OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Authscan explanation failed: {exc}")
        print(json.dumps(diff_doc, indent=2, sort_keys=True))
        if args.fail_on_new and diff_doc["status"] == "REGRESSION_DETECTED":
            return EXIT_VERDICT_ABSTAINED
        return EXIT_OK

    if args.cmd in ("verify-change", "sign-observation", "approve-change", "check-approval"):
        return _run_workflow(args)

    if args.cmd == "keygen":
        return _run_keygen(args.out_dir, args.key_id)

    if args.cmd == "export-demo":
        return _run_export_demo(args.out_dir)

    if args.cmd == "export-sarif":
        from vata_sentinel.ci_explain import CI_EXPLAIN_SCHEMA_VERSION
        from vata_sentinel.reporting.sarif import authscan_diff_to_sarif, report_to_sarif

        try:
            doc = _read_json_object(args.document, "Document")
            if args.out.resolve() == args.document.resolve():
                raise _InputError("--out must not overwrite the source document.")
            uri = args.document.as_posix() if not args.document.is_absolute() else args.document.name
            if doc.get("schema_version") == CI_EXPLAIN_SCHEMA_VERSION:
                sarif = authscan_diff_to_sarif(doc, fallback_uri=uri)
            else:
                errors = validate_report_schema(doc)
                if errors:
                    raise _InputError(f"Report failed schema validation: {errors[0]}")
                sarif = report_to_sarif(doc, uri)
            save_json_file(args.out, sarif)
        except (OSError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"SARIF export failed: {exc}")
        print(json.dumps({"written": str(args.out), "results": len(sarif["runs"][0]["results"])}, indent=2, sort_keys=True))
        return EXIT_OK

    return EXIT_USAGE


def _run_workflow(args: argparse.Namespace) -> int:
    from vata_sentinel import agent_workflow as wf
    from vata_sentinel.applicability import read_gate_json
    from vata_sentinel.reporting import sign_report

    def load(path: Path) -> dict[str, Any]:
        try:
            return read_gate_json(path)
        except (OSError, ValueError) as exc:
            raise wf.WorkflowError(f"Cannot read {path}: {type(exc).__name__}") from None

    def key() -> str:
        try:
            return args.sign_key.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            raise wf.WorkflowError(f"Cannot read signing key {args.sign_key}.") from None

    try:
        if args.cmd == "sign-observation":
            obs = wf._require(load(args.observation), wf.OBSERVATION_SCHEMA,
                              {"task_id": str, "revision": str, "observed": dict}, "Observation")
            save_json_file(args.out, sign_report(obs, key(), args.key_id))
            print(json.dumps({"written": str(args.out)}))
            return EXIT_OK
        policy = load(args.policy)
        change = load(args.change)
        if args.cmd == "verify-change":
            res = wf.verify_change(policy, load(args.brief), change, [load(p) for p in args.observation],
                                   key(), args.key_id)
            save_json_file(args.out, res["report"])
            verdicts = {f["claim_id"]: f["verdict"] for f in res["report"]["qualified_findings"]}
            print(json.dumps({"status": res["status"], "approved": False, "report": str(args.out),
                              "verdicts": verdicts}, indent=2, sort_keys=True))
            return EXIT_OK if res["status"] == wf.AWAITING else _strict_verdict_exit_code(res["report"]) or EXIT_VERDICT_ABSTAINED
        report = load(args.report)
        if args.cmd == "approve-change":
            keys = wf.load_policy(policy)
            if args.key_id not in keys["approver"]:
                raise wf.WorkflowError("The approver key is not listed in the policy.")
            if not args.approver.strip():
                raise wf.WorkflowError("--approver must not be empty.")
            pre = wf.check_approval(policy, report, None, change)
            if pre["reason"] != "APPROVAL_MISSING":
                print(json.dumps(pre, indent=2, sort_keys=True))
                return EXIT_VERIFICATION_FAILED
            approval = wf.sign_approval(report, args.approver.strip(), key(), args.key_id)
            res = wf.check_approval(policy, report, approval, change)
            if res["approved"]:
                save_json_file(args.out, approval)
        else:
            approval = load(args.approval) if args.approval is not None else None
            res = wf.check_approval(policy, report, approval, change)
    except (ValueError, OSError) as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Workflow step failed: {exc}")
    print(json.dumps(res, indent=2, sort_keys=True))
    if res["approved"]:
        return EXIT_OK
    return EXIT_VERDICT_ABSTAINED if res["reason"] == "APPROVAL_MISSING" else EXIT_VERIFICATION_FAILED


def _run_keygen(out_dir: Path, key_id: str) -> int:
    import os
    import re

    from vata_sentinel.reporting import generate_ed25519_keypair

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", key_id):
        return _emit_cli_error(EXIT_INVALID_INPUT, "--key-id must be 1-128 characters of letters, digits, '.', '_', ':' or '-'.")
    if key_id in ("keys", "key_id", "public_key", "alg"):
        return _emit_cli_error(EXIT_INVALID_INPUT, f"--key-id {key_id!r} is reserved by the public key file format.")
    priv_path = out_dir / "operator.key"
    pub_path = out_dir / "operator.pub.json"
    for path in (priv_path, pub_path):
        if path.exists() or path.is_symlink():
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Refusing to overwrite existing key file: {path}")
    priv_b64, pub_b64 = generate_ed25519_keypair()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(priv_b64 + "\n")
        with pub_path.open("x", encoding="utf-8") as fh:
            fh.write(json.dumps({key_id: pub_b64}, indent=2) + "\n")
    except OSError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Cannot write key files in {out_dir}: {type(exc).__name__}")
    print(json.dumps({"key_id": key_id, "private_key_path": str(priv_path), "public_key_path": str(pub_path)}, indent=2, sort_keys=True))
    return EXIT_OK


def _run_export_demo(out_dir: Path) -> int:
    import shutil

    demo_dir = _find_demo_dir()
    if out_dir.resolve().is_relative_to(demo_dir.resolve()):
        return _emit_cli_error(EXIT_INVALID_INPUT, "--out-dir must be outside the bundled demo directory.")
    try:
        if out_dir.is_symlink() or (out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir()))):
            return _emit_cli_error(EXIT_INVALID_INPUT, f"--out-dir must be a new or empty directory: {out_dir}")
        shutil.copytree(demo_dir, out_dir, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    except OSError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Cannot export demo to {out_dir}: {type(exc).__name__}")
    print(json.dumps({
        "written": str(out_dir),
        "manifest": str(out_dir / "incident_manifest.json"),
        "public_key_path": str(out_dir / "keys" / "operator.pub.json"),
        "note": "Synthetic demo data and demo-only keys. Never use these keys in production.",
    }, indent=2, sort_keys=True))
    return EXIT_OK


def _run_skills_sh(args: argparse.Namespace) -> int:
    import os

    from vata_sentinel import skills_sh

    token = None
    if args.github_auth:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if not token:
            return _emit_cli_error(EXIT_INVALID_INPUT, "--github-auth needs GITHUB_TOKEN or GH_TOKEN in the environment.")
    try:
        skills_sh.parse_skill_id(args.skill)
    except skills_sh.SkillsShError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, str(exc))
    fetch = skills_sh.make_fetcher(token)

    if args.cmd in ("verify-skills-sh", "diff-skills-sh"):
        if not args.pub.is_file():
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Public key file not found: {args.pub}")
        try:
            keys = load_public_keys(args.pub)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Malformed or unrecognized public key file {args.pub}: {exc}")
        if args.cmd == "diff-skills-sh":
            from vata_sentinel.skills_sh_diff import diff_skill, render_diff_text

            try:
                res = diff_skill(args.skill, args.record, keys, skill_dir=args.skill_dir, ref=args.ref or "HEAD",
                                 fetch=fetch, reviewed_dir=args.reviewed_dir, context=args.context)
            except skills_sh.SkillsShError as exc:
                return _emit_cli_error(EXIT_INVALID_INPUT, str(exc))
            if args.format == "text":
                print(render_diff_text(res), end="")
            else:
                print(json.dumps(res, indent=2, sort_keys=True))
        else:
            res = skills_sh.verify_skill(args.skill, args.record, keys, skill_dir=args.skill_dir,
                                         ref=args.ref or "HEAD", fetch=fetch, with_marketplace=args.with_marketplace)
            print(json.dumps(res, indent=2, sort_keys=True))
        return {"SUPPORTED": EXIT_OK, "CONTRADICTED": EXIT_VERDICT_CONTRADICTED}.get(
            res["verdict"], EXIT_VERDICT_ABSTAINED
        )

    try:
        if args.cmd == "inspect-skills-sh":
            res = skills_sh.inspect_skill(fetch, args.skill, args.ref, args.skill_path, args.scope)
            print(json.dumps(res, indent=2, sort_keys=True))
            return EXIT_OK
        if os.path.lexists(args.out):
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Refusing to overwrite existing file: {args.out}")
        try:
            key = args.sign_key.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Cannot read signing key file: {args.sign_key}")
        record = skills_sh.build_record(fetch, args.skill, args.commit, args.auditor, args.result,
                                        skill_path=args.skill_path, scope=args.scope, audited_at=args.audited_at,
                                        note=args.note, include_marketplace=args.with_marketplace)
        signed = skills_sh.sign_record(record, key, args.key_id)
        try:
            with args.out.open("x", encoding="utf-8") as fh:
                fh.write(json.dumps(signed, indent=2, sort_keys=True) + "\n")
        except OSError as exc:
            return _emit_cli_error(EXIT_INVALID_INPUT, f"Cannot write record {args.out}: {type(exc).__name__}")
        print(json.dumps({"written": str(args.out), "skill_id": record["skill_id"], "commit": record["commit"],
                          "skill_path": record["skill_path"], "file_count": len(record["files"]),
                          "key_id": args.key_id}, indent=2, sort_keys=True))
        return EXIT_OK
    except skills_sh.SkillsShError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, str(exc))


def main_guarded(argv: list[str] | None = None) -> int:
    try:
        return main(argv)
    except ResourceUnavailableError as exc:
        return _emit_cli_error(EXIT_INVALID_INPUT, f"Required resource unavailable or malformed: {exc}")
    except KeyboardInterrupt:
        return _emit_cli_error(EXIT_RUNTIME_ERROR, "Interrupted.")
    except Exception as exc:  # fail closed with a structured error instead of a traceback
        return _emit_cli_error(EXIT_RUNTIME_ERROR, f"Unexpected {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    raise SystemExit(main_guarded())
