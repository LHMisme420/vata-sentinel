"""Investigation report builder, JSON Schema validator, and Markdown renderer."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

import jsonschema

from vata_sentinel import __version__
from vata_sentinel.resources import ResourceUnavailableError, load_report_schema_text
from vata_sentinel.models import (
    EvidenceRecord,
    ExecutionSummary,
    QualifiedFinding,
    SecurityEvent,
    utc_now_iso,
)
from vata_sentinel.reporting.signing import (
    compute_report_sha256,
    sha256_hex,
    sign_report,
    verify_signed_report,
)
from vata_sentinel.security import TargetAuthorizationPolicy, sanitize_sensitive_text


def _find_default_schema() -> Path:
    """Backward-compatible path lookup (packaged schema first, source tree second)."""
    candidates = [
        Path(__file__).resolve().parents[1] / "data" / "schemas" / "investigation_report.schema.json",
        Path(__file__).resolve().parents[3] / "schemas" / "investigation_report.schema.json",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[0]


DEFAULT_SCHEMA_PATH = _find_default_schema()


def validate_report_schema(
    report: dict[str, Any],
    schema_path: str | Path | None = None,
) -> list[str]:
    """Validate a report dict against schemas/investigation_report.schema.json.

    Returns a list of error strings (empty list means valid).
    """
    schema_text, schema_source = load_report_schema_text(schema_path)
    try:
        schema = json.loads(schema_text)
    except json.JSONDecodeError as exc:
        raise ResourceUnavailableError(f"Malformed JSON in report schema {schema_source}: {exc}") from exc
    if not isinstance(schema, dict):
        raise ResourceUnavailableError(f"Report schema {schema_source} must be a JSON object.")
    try:
        jsonschema.Draft202012Validator.check_schema(schema)
    except jsonschema.SchemaError as exc:
        raise ResourceUnavailableError(f"Invalid JSON Schema in {schema_source}: {exc.message}") from exc
    validator = jsonschema.Draft202012Validator(
        schema,
        format_checker=jsonschema.FormatChecker(),
    )
    return [f"{list(err.path)}: {err.message}" for err in validator.iter_errors(report)]


def build_investigation_report(
    *,
    incident_id: str,
    llm_metadata: dict[str, str],
    policy: TargetAuthorizationPolicy,
    execution_summary: ExecutionSummary,
    evidence_items: list[EvidenceRecord],
    qualified_findings: list[QualifiedFinding],
    security_events: list[SecurityEvent],
    limitations: list[str],
    private_key_b64: str | None = None,
    key_id: str | None = None,
    report_id: str | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Assemble, hash, optionally sign, and schema-validate a VATA Sentinel report."""
    report: dict[str, Any] = {
        "schema_version": "vata-sentinel-report-v1",
        "report_id": report_id or f"rpt-{uuid.uuid4().hex[:12]}",
        "incident_id": incident_id,
        "generated_at": generated_at or utc_now_iso(),
        "agent_version": __version__,
        "llm_provider": dict(llm_metadata),
        "authorization_scope": policy.to_scope_dict(),
        "execution_summary": execution_summary.to_dict(),
        "evidence_items": [e.to_dict() for e in evidence_items],
        "qualified_findings": [f.to_dict() for f in qualified_findings],
        "security_events": [s.to_dict() for s in security_events],
        "limitations": list(limitations),
        "report_sha256": "",
    }
    report["report_sha256"] = compute_report_sha256(report)

    if private_key_b64 and key_id:
        report = sign_report(report, private_key_b64=private_key_b64, key_id=key_id)

    errors = validate_report_schema(report)
    if errors:
        raise ValueError(f"Generated report failed JSON Schema validation: {errors}")
    return report


def render_markdown_summary(report: dict[str, Any]) -> str:
    """Render a concise human-readable Markdown summary of a VATA Sentinel report."""
    lines: list[str] = []
    lines.append(f"# VATA Sentinel Investigation Report: {report['incident_id']}")
    lines.append("")
    lines.append(f"- **Report ID**: `{report['report_id']}`")
    lines.append(f"- **Generated At**: {report['generated_at']}")
    lines.append(
        f"- **LLM Provider**: {report['llm_provider']['provider_name']} "
        f"(`{report['llm_provider']['model']}`, mode=`{report['llm_provider']['mode']}`)"
    )
    es = report["execution_summary"]
    lines.append(
        f"- **Execution**: {es['termination_reason']} "
        f"(steps={es['steps_taken']}/{es['max_steps']}, "
        f"tools={es['tool_calls_made']}/{es['max_tool_calls']}, "
        f"tokens={es['tokens_used']}/{es['max_tokens']})"
    )
    lines.append(f"- **Report SHA-256**: `{report['report_sha256']}`")
    sig = report.get("operator_signature")
    if sig:
        lines.append(f"- **Signature**: Ed25519 (`key_id={sig['key_id']}`)")
    else:
        lines.append("- **Signature**: UNSIGNED")
    lines.append("")
    lines.append("## Qualified Findings")
    lines.append("")
    for f in report["qualified_findings"]:
        lines.append(f"### [{f['verdict']}] {f['claim_id']}: {f['claim']}")
        lines.append(f"- **Evidence IDs**: {', '.join(f['evidence_ids']) if f['evidence_ids'] else 'None'}")
        lines.append(f"- **Reasoning**: {f['reasoning']}")
        if f["limitations"]:
            lines.append("- **Limitations**:")
            for lim in f["limitations"]:
                lines.append(f"  - {lim}")
        lines.append("")

    if report["security_events"]:
        lines.append("## Security Boundary Events")
        lines.append("")
        for ev in report["security_events"]:
            lines.append(f"- **[{ev['action']}] {ev['category']}** (`{ev['event_id']}`): {ev['detail']}")
        lines.append("")

    if report["limitations"]:
        lines.append("## Global Investigation Limitations")
        lines.append("")
        for lim in report["limitations"]:
            lines.append(f"- {lim}")
        lines.append("")

    d1_items = [e for e in report.get("evidence_items", []) if e.get("kind") == "siu_d1_provenance_analysis"]
    if d1_items:
        lines.append("## D1 Provenance Enrichment & Trust Boundary")
        lines.append("")
        for ev in d1_items:
            d = ev.get("details") or {}
            cov = d.get("coverage_summary") or {}
            tb = d.get("trust_boundary") or {}
            pt = d.get("plaintext_path_safety") or {}
            gate = d.get("pipeline_verdict_gate") or {}
            alerts = [a.get("code") for a in (d.get("coverage_alerts") or [])]
            lines.append(
                f"- **{ev['evidence_id']}**: coverage={cov.get('resolved')}/{cov.get('total_canary_hits')}, "
                f"approved_findings={gate.get('approved_finding_count')}, "
                f"gated_findings={gate.get('gated_finding_count')}, "
                f"offline_signature_verified={tb.get('offline_signature_verified')}, "
                f"assurance_counts={tb.get('assurance_counts')}, "
                f"storage_mode={pt.get('storage_mode')}, alerts={alerts}"
            )
        lines.append("")

    return sanitize_sensitive_text("\n".join(lines))


def write_case_bundle(
    report: dict[str, Any],
    case_dir: str | Path,
) -> dict[str, Any]:
    """Write a deterministic, reproducible case bundle with SHA256SUMS.txt."""
    out = Path(case_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "signed_investigation_report.json"
    summary_path = out / "investigation_summary.md"
    sums_path = out / "SHA256SUMS.txt"

    report_bytes = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    summary_bytes = render_markdown_summary(report).encode("utf-8")
    report_path.write_bytes(report_bytes)
    summary_path.write_bytes(summary_bytes)

    hashes = {
        "investigation_summary.md": sha256_hex(summary_bytes),
        "signed_investigation_report.json": sha256_hex(report_bytes),
    }
    sums_lines = [f"{hashes[name]}  {name}" for name in sorted(hashes)]
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    sums_path.write_bytes(sums_bytes)

    return {
        "case_dir": str(out),
        "report_path": str(report_path),
        "summary_path": str(summary_path),
        "sha256sums_path": str(sums_path),
        "file_hashes": hashes,
        "sha256sums_sha256": sha256_hex(sums_bytes),
    }


def _unlisted_bundle_entries(root: Path, listed: set[str]) -> list[str]:
    """Return bundle entries not covered by the manifest (hidden files and subdirectories included)."""
    allowed = set(listed) | {"SHA256SUMS.txt"}
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        for d in list(dirnames):
            if (here / d).is_symlink():
                rel = (here / d).relative_to(root).as_posix()
                if rel not in allowed:
                    found.append(rel)
        for fn in filenames:
            rel = (here / fn).relative_to(root).as_posix()
            if rel not in allowed:
                found.append(rel)
    return sorted(found)


def verify_case_bundle(
    case_dir: str | Path,
    trusted_public_keys: dict[str, str],
    schema_path: str | Path | None = None,
) -> dict[str, Any]:
    """Fail-closed verification of a case bundle (SHA256SUMS.txt + signed report)."""
    root = Path(case_dir)
    errors: list[str] = []
    sums_path = root / "SHA256SUMS.txt"
    report_path = root / "signed_investigation_report.json"

    manifest_ok = False
    verified_files: list[str] = []
    if not sums_path.is_file():
        errors.append(f"Missing SHA256SUMS.txt in {root}")
    else:
        entries = [
            line.strip()
            for line in sums_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        if not entries:
            errors.append("SHA256SUMS.txt is empty.")
        else:
            all_match = True
            seen_report = False
            seen_names: set[str] = set()
            for line in entries:
                parts = line.split(None, 1)
                if len(parts) != 2:
                    errors.append(f"Malformed SHA256SUMS line: {line!r}")
                    all_match = False
                    continue
                expected_hex, rel_name = parts[0].lower(), parts[1].strip()
                if rel_name in seen_names:
                    errors.append(f"Duplicate SHA256SUMS entry for {rel_name!r}")
                    all_match = False
                    continue
                seen_names.add(rel_name)
                if len(expected_hex) != 64 or any(c not in "0123456789abcdef" for c in expected_hex):
                    errors.append(f"Invalid SHA-256 hex digest for {rel_name!r}: {expected_hex!r}")
                    all_match = False
                    continue
                target = (root / rel_name).resolve()
                try:
                    target.relative_to(root.resolve())
                except ValueError:
                    errors.append(f"Disallowed path traversal in SHA256SUMS: {rel_name!r}")
                    all_match = False
                    continue
                if not target.is_file():
                    errors.append(f"Missing file listed in SHA256SUMS: {rel_name!r}")
                    all_match = False
                    continue
                actual_hex = sha256_hex(target.read_bytes())
                if actual_hex != expected_hex:
                    errors.append(
                        f"SHA-256 mismatch for {rel_name}: expected={expected_hex}, actual={actual_hex}"
                    )
                    all_match = False
                else:
                    verified_files.append(rel_name)
                    if rel_name == "signed_investigation_report.json":
                        seen_report = True
            if not seen_report:
                errors.append("SHA256SUMS.txt does not cover signed_investigation_report.json.")
                all_match = False
            # Completeness: every file in the bundle directory must be listed in SHA256SUMS.txt
            # (or be SHA256SUMS.txt itself). An unlisted file, symlink or special file is not
            # covered by the manifest, so the bundle is rejected (fail closed).
            unlisted = _unlisted_bundle_entries(root, seen_names)
            if unlisted:
                for rel in unlisted:
                    errors.append(f"Unlisted file in case bundle (not covered by SHA256SUMS.txt): {rel!r}")
                all_match = False
            manifest_ok = all_match

    report_verdict: dict[str, Any] | None = None
    if not report_path.is_file():
        errors.append(f"Missing signed_investigation_report.json in {root}")
    else:
        try:
            report_path.resolve().relative_to(root.resolve())
        except ValueError:
            errors.append("Disallowed symlink escape for signed_investigation_report.json.")
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            schema_errs = validate_report_schema(report, schema_path=schema_path)
            res = verify_signed_report(report, trusted_public_keys, schema_errors=schema_errs)
            report_verdict = res.to_dict()
            if not res.valid:
                errors.extend(res.errors)
        except Exception as exc:
            errors.append(f"Failed to parse or verify report: {exc}")

    overall_valid = manifest_ok and bool(report_verdict and report_verdict.get("valid")) and not errors
    # The top-level trust_level describes the whole bundle. An invalid bundle is never reported as
    # CRYPTOGRAPHICALLY_VERIFIED, even when the inner signed report itself verifies; that inner
    # result stays available in report_verification.trust_level.
    trust_level = "CRYPTOGRAPHICALLY_VERIFIED" if overall_valid else "VERIFICATION_FAILED"
    return {
        "valid": overall_valid,
        "manifest_ok": manifest_ok,
        "verified_files": verified_files,
        "trust_level": trust_level,
        "report_verification": report_verdict,
        "errors": errors,
    }

