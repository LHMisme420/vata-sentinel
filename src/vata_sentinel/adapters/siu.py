"""MCP-SIU adapter (github.com/LHMisme420/mcp-siu) for tamper detection, traffic scoring, canary & Ed25519 verification."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from vata_sentinel.adapters.verifier_env import (
    GATE_SOURCE,
    MIN_SIU_VERSION_STR,
    VERIFIER_UNAVAILABLE_EXIT,
    isolated_python,
    neutral_cwd,
    sanitized_subprocess_env,
    strip_provenance,
)
from vata_sentinel.models import EvidenceRecord, SecurityEvent, VerificationStatus, utc_now_iso
from vata_sentinel.reporting.signing import canonical_json_bytes, load_public_keys, sha256_hex
from vata_sentinel.security import (
    TargetAuthorizationPolicy,
    detect_prompt_injections,
    sanitize_evidence_payload,
    sanitize_sensitive_text,
)

EXCERPT_CAP = 2048  # mcp_authscan._common: body[:2048]
MIN_AUTHSCAN_VERSION: tuple[int, int, int] = (1, 1, 61)
MIN_AUTHSCAN_VERSION_STR = "1.1.61"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _parse_semver(text: str | None) -> tuple[int, int, int] | None:
    if not text:
        return None
    m = _SEMVER_RE.search(text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _b64d(text: str) -> bytes:
    cleaned = text.strip()
    return base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))


# mcp_authscan.verification authenticity verdicts that mean a signature was present but failed.
AUTHSCAN_SIGNATURE_FAILURES = ("SIGNATURE INVALID", "DIVERGENCE", "KEY NOT VALID", "UNREADABLE", "UNSUPPORTED FORM")


def _is_authscan_trust_anchor(path: Path) -> bool:
    """True if a key file uses an mcp-authscan trust-anchor shape.

    Accepted shapes: published keys.json (a JSON list of {key_id, alg, public_key}),
    {"keys": [...]} and key-history-v1 ({"schema": "key-history-v1", "keys": [...]}).
    """
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if isinstance(raw, list):
        return True
    return isinstance(raw, dict) and isinstance(raw.get("keys"), list)


def _is_native_authscan_report(report: dict[str, Any]) -> bool:
    """True if the artifact declares itself a real mcp-authscan hashed report.

    Real schema-3 reports declare hash_scheme (verdict-v3/verdict-v4/...). VATA Sentinel's
    synthetic demo reports carry neither and use the Sentinel operator_signature convention.
    """
    return "hash_scheme" in report or "evidence_hash_scheme" in report


class MCPSIUAdapter:
    """Adapter wrapping real mcp-siu utilities with fail-closed verification."""

    def __init__(
        self,
        policy: TargetAuthorizationPolicy,
        python_executable: str | None = None,
        siu_repo_path: str | Path | None = None,
        timeout_seconds: float = 45.0,
    ) -> None:
        self.policy = policy
        self.python_executable = python_executable or sys.executable
        # RC3: verifier code is loaded only from installed distributions of this interpreter's
        # environment. Source-directory overrides are accepted for API compatibility but ignored.
        self.siu_repo_path: Path | None = None
        self.ignored_source_overrides: list[str] = []
        if siu_repo_path is not None:
            self.ignored_source_overrides.append("siu_repo_path argument")
        if os.environ.get("MCP_SIU_PATH"):
            self.ignored_source_overrides.append("MCP_SIU_PATH environment variable")
        self.timeout_seconds = timeout_seconds
        self._counter = 0
        self._compat_cache: dict[str, Any] | None = None

    def _next_id(self, prefix: str = "ev-siu") -> str:
        self._counter += 1
        return f"{prefix}-{self._counter:03d}"

    def _subprocess_env(self) -> dict[str, str]:
        return sanitized_subprocess_env()

    def _gate_command(self, mode: str, module: str | None = None, args: list[str] | None = None) -> list[str]:
        cmd = [*isolated_python(self.python_executable), "-c", GATE_SOURCE, mode]
        if module is not None:
            cmd.append(module)
        cmd.extend(args or [])
        return cmd

    def check_compatibility(self, *, refresh: bool = False) -> dict[str, Any]:
        """Inspect runtime mcp-siu and mcp-authscan availability and version compatibility."""
        if self._compat_cache is not None and not refresh:
            return dict(self._compat_cache)

        try:
            proc = subprocess.run(
                self._gate_command("probe"),
                capture_output=True,
                text=True,
                timeout=min(self.timeout_seconds, 10.0),
                env=self._subprocess_env(),
                cwd=neutral_cwd(),
                check=False,
            )
            probe = json.loads((proc.stdout or "").strip()) if proc.returncode == 0 else {}
            if not isinstance(probe, dict):
                probe = {}
        except Exception:
            probe = {}

        siu_available = bool(probe.get("siu_importable", False))
        siu_version = probe.get("siu_version")
        authscan_version = probe.get("authscan_version")
        authscan_verify_available = bool(probe.get("authscan_verify_available", False))
        parsed_authscan = _parse_semver(authscan_version if isinstance(authscan_version, str) else None)
        meets_min = bool(parsed_authscan and parsed_authscan >= MIN_AUTHSCAN_VERSION)
        native_supported = bool(siu_available and authscan_verify_available and meets_min)
        version_skew = bool(authscan_version is not None and not native_supported)

        info: dict[str, Any] = {
            "siu_available": siu_available,
            "siu_version": siu_version,
            "siu_source": "installed",
            "verifier_launch": "isolated (-I) interpreter, sanitized environment, installed distributions only",
            "min_siu_version": MIN_SIU_VERSION_STR,
            "verifier_provenance": probe.get("provenance"),
            "ignored_source_overrides": list(self.ignored_source_overrides),
            "authscan_version": authscan_version,
            "authscan_verify_available": authscan_verify_available,
            "min_authscan_version": MIN_AUTHSCAN_VERSION_STR,
            "authscan_meets_min_version": meets_min,
            "native_verify_supported": native_supported,
            "version_skew_detected": version_skew,
        }
        self._compat_cache = dict(info)
        return info

    def _run_siu_module(self, module: str, args: list[str]) -> tuple[int | None, dict[str, Any] | None, str]:
        cmd = self._gate_command("module", module, list(args))
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=self._subprocess_env(),
                cwd=neutral_cwd(),
                check=False,
            )
        except FileNotFoundError:
            return None, None, f"Python executable not found: {self.python_executable!r}"
        except subprocess.TimeoutExpired:
            return None, None, f"Subprocess timed out after {self.timeout_seconds}s"

        stdout = (proc.stdout or "").strip()
        stderr_clean = strip_provenance(proc.stderr)
        if proc.returncode == VERIFIER_UNAVAILABLE_EXIT:
            return proc.returncode, None, (stderr_clean or "Required verifier is unavailable in the authorized environment")[:400]
        if not stdout:
            return proc.returncode, None, (stderr_clean or "Empty stdout from mcp-siu")[:400]
        try:
            parsed = json.loads(stdout)
            if not isinstance(parsed, dict):
                return proc.returncode, None, "mcp-siu output JSON root was not an object"
            return proc.returncode, parsed, stderr_clean[:300]
        except json.JSONDecodeError as exc:
            return proc.returncode, None, f"Malformed JSON from {module}: {exc}"

    def _deterministic_authscan_integrity_checks(
        self,
        report: dict[str, Any],
        trusted_keys: dict[str, str] | None,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Fail-closed checks mirroring mcp-siu H01/H02/H03/S01/S05/S06 + Ed25519 signature check."""
        flags: list[dict[str, Any]] = []
        sig_verified = False

        # H03: counts / findings_count agreement with probes/findings
        probes = report.get("probes") if isinstance(report.get("probes"), list) else []
        scored = [p for p in probes if isinstance(p, dict) and not str(p.get("probe_id", "")).startswith("DESC-")]
        observed: dict[str, int] = {}
        for p in scored:
            st = str(p.get("status", ""))
            observed[st] = observed.get(st, 0) + 1
        counts = report.get("counts") if isinstance(report.get("counts"), dict) else {}
        for k in ("PASS", "FAIL", "NOT_OBSERVED", "EXCLUDED", "NOT_IMPLEMENTED"):
            if k in counts and int(counts[k]) != observed.get(k, 0):
                flags.append({"id": "H03_COUNTS_FORGED", "kind": "HARD", "detail": f"counts[{k}]={counts[k]} != observed {observed.get(k, 0)}"})
                break
        if "in_scope" in counts and int(counts["in_scope"]) != len(scored):
            flags.append({"id": "H03_COUNTS_FORGED", "kind": "HARD", "detail": f"counts[in_scope]={counts['in_scope']} != len(scored)={len(scored)}"})
        findings = report.get("findings") if isinstance(report.get("findings"), list) else []
        if "findings_count" in report and int(report["findings_count"]) != len(findings):
            flags.append({"id": "H03_COUNTS_FORGED", "kind": "HARD", "detail": f"findings_count={report['findings_count']} != len(findings)={len(findings)}"})

        # H02: target host splice check
        target_host = urlparse(str(report.get("target", ""))).hostname
        if target_host:
            for p in scored:
                ep = p.get("endpoint")
                if isinstance(ep, str) and ep.startswith(("http://", "https://")):
                    ep_host = urlparse(ep).hostname
                    if ep_host and ep_host.lower() != target_host.lower():
                        flags.append({"id": "H02_TARGET_SPLICE", "kind": "HARD", "detail": f"probe endpoint host {ep_host!r} != target host {target_host!r}"})
                        break

        # S01: body_excerpt vs body_sha256
        for p in scored:
            excerpt = p.get("body_excerpt")
            body_sha = p.get("body_sha256")
            if isinstance(excerpt, str) and isinstance(body_sha, str) and len(excerpt) < EXCERPT_CAP:
                actual = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
                if actual != body_sha:
                    flags.append({"id": "S01_BODY_DIGEST_MISMATCH", "kind": "SOFT", "detail": f"probe {p.get('name')} body_excerpt sha256 mismatch"})
                    break

        # Report hash check if hash_covers is present
        hash_covers = report.get("hash_covers")
        declared_hash = report.get("report_hash")
        if isinstance(hash_covers, list) and isinstance(declared_hash, str):
            covered_obj = {k: report[k] for k in hash_covers if k in report}
            actual_hash = sha256_hex(canonical_json_bytes(covered_obj))
            if actual_hash != declared_hash:
                flags.append({"id": "H01_REPORT_HASH_MISMATCH", "kind": "HARD", "detail": f"report_hash mismatch: declared={declared_hash}, actual={actual_hash}"})

        # Ed25519 signature check (supports both operator_signature and authscan signature over signed_keys)
        sig_block = report.get("operator_signature") or report.get("signature")
        if not isinstance(sig_block, dict):
            flags.append({"id": "S05_UNSIGNED", "kind": "SOFT", "detail": "report carries no signature"})
        else:
            key_id = sig_block.get("key_id")
            sig_val = sig_block.get("sig") or sig_block.get("value")
            if not trusted_keys or not isinstance(key_id, str) or key_id not in trusted_keys:
                flags.append({"id": "S06_UNKNOWN_SIGNER", "kind": "SOFT", "detail": f"signer key_id={key_id!r} not in trusted keys"})
            elif not isinstance(sig_val, str):
                flags.append({"id": "H01_SIGNATURE_MALFORMED", "kind": "HARD", "detail": "signature value missing"})
            else:
                if "operator_signature" in report:
                    payload = canonical_json_bytes({k: v for k, v in report.items() if k != "operator_signature"})
                elif isinstance(report.get("signed_keys"), list):
                    payload = canonical_json_bytes({k: report[k] for k in report["signed_keys"] if k in report})
                else:
                    payload = canonical_json_bytes({k: v for k, v in report.items() if k != "signature"})
                try:
                    pub = Ed25519PublicKey.from_public_bytes(_b64d(trusted_keys[key_id]))
                    pub.verify(_b64d(sig_val), payload)
                    sig_verified = True
                except (InvalidSignature, ValueError) as exc:
                    flags.append({"id": "H01_SIGNATURE_INVALID", "kind": "HARD", "detail": f"Ed25519 signature verification failed: {exc}"})

        return flags, sig_verified

    def verify_authscan_report(
        self,
        report_path: str | Path,
        *,
        keys_path: str | Path | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Verify an mcp-authscan report using real mcp-siu CLI + fail-closed local checks."""
        events: list[SecurityEvent] = []
        resolved = self.policy.authorize_artifact_path(report_path)
        resolved_keys = self.policy.authorize_artifact_path(keys_path) if keys_path else None
        ev_id = self._next_id("ev-siu-report")
        now = utc_now_iso()

        if not resolved.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Report not found for SIU verification: {resolved}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu",
                    kind="siu_report_verification",
                    artifact_uri=str(resolved),
                    sha256=hashlib.sha256(f"missing:{resolved}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Report file missing: {resolved.name}",
                    details={"error": "FileNotFoundError"},
                    limitations=["Report file did not exist."],
                ),
                events,
            )

        raw_bytes = resolved.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        try:
            report_obj = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(report_obj, dict):
                raise ValueError("JSON root must be an object")
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Malformed JSON report passed to SIU: {exc}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu",
                    kind="siu_report_verification",
                    artifact_uri=str(resolved),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Malformed JSON report: {exc}",
                    details={"error": str(exc)},
                    limitations=["Artifact could not be parsed as JSON."],
                ),
                events,
            )

        trusted_keys: dict[str, str] | None = None
        keys_are_authscan_anchor = bool(resolved_keys is not None and _is_authscan_trust_anchor(resolved_keys))
        if resolved_keys is not None:
            try:
                trusted_keys = load_public_keys(resolved_keys)
            except Exception as exc:
                events.append(
                    SecurityEvent(
                        event_id=f"sec-{ev_id}-keys",
                        category="SIGNATURE_VERIFICATION_FAILED",
                        action="RECORDED",
                        detail=f"Failed to load trusted keys from {resolved_keys.name}: {exc}",
                    )
                )

        # 0. Inspect runtime version/capability compatibility
        compat = self.check_compatibility()

        # 1. Invoke real mcp-siu CLI
        cli_args = [str(resolved)]
        if resolved_keys is not None:
            cli_args.extend(["--keys", str(resolved_keys)])
        rc, siu_out, err = self._run_siu_module("mcp_siu", cli_args)

        limitations: list[str] = []
        cli_verdict = (siu_out or {}).get("verdict") if isinstance(siu_out, dict) else None
        cli_flags = (siu_out or {}).get("flags") if isinstance(siu_out, dict) else []
        native_delegation_used = bool(
            compat.get("native_verify_supported")
            and rc is not None
            and isinstance(siu_out, dict)
            and cli_verdict in ("CLEAN", "SUSPECT", "COMPROMISED")
        )

        if rc is None or siu_out is None:
            limitations.append(f"mcp-siu CLI invocation failed: {err}")
        elif cli_verdict == "INDETERMINATE":
            reason = str(siu_out.get("reason") or "INDETERMINATE")
            if compat.get("version_skew_detected"):
                limitations.append(
                    f"mcp-siu CLI returned INDETERMINATE ({reason}) due to mcp-authscan version skew "
                    f"(installed={compat.get('authscan_version')}, required>={MIN_AUTHSCAN_VERSION_STR}); "
                    f"supplemented with fail-closed Ed25519/structural verification."
                )
            else:
                limitations.append(
                    f"mcp-siu CLI returned INDETERMINATE ({reason}); supplemented with fail-closed Ed25519/structural verification."
                )

        # 2a. Real mcp-authscan reports: integrity and signature verification are decided ONLY by the
        # authoritative mcp_authscan.verify engine (directly and through mcp-siu). Sentinel never
        # recomputes an AuthScan report_hash itself.
        siu_av = (siu_out or {}).get("authscan_verify") if isinstance(siu_out, dict) else None
        if _is_native_authscan_report(report_obj) or (
            isinstance(siu_av, dict) and siu_av.get("integrity") in ("INTACT", "ALTERED")
        ):
            return self._authoritative_authscan_verification(
                resolved=resolved,
                report_obj=report_obj,
                digest=digest,
                ev_id=ev_id,
                now=now,
                events=events,
                compat=compat,
                siu_rc=rc,
                siu_out=siu_out if isinstance(siu_out, dict) else None,
                siu_err=err,
                keys_path=resolved_keys,
                keys_are_authscan_anchor=keys_are_authscan_anchor,
                limitations=limitations,
            )

        # 2b. Non-AuthScan (VATA synthetic / Sentinel operator_signature) reports: local checks.
        local_flags, sig_verified = self._deterministic_authscan_integrity_checks(report_obj, trusted_keys)
        hard_flags = [f for f in local_flags if f["kind"] == "HARD"]
        soft_flags = [f for f in local_flags if f["kind"] == "SOFT"]

        if cli_verdict == "COMPROMISED" or hard_flags:
            status = VerificationStatus.TAMPERED
            effective_verdict = "COMPROMISED"
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-tamper",
                    category="TAMPERING_DETECTED",
                    action="RECORDED",
                    detail=f"Tampering detected in {resolved.name}: {[f['id'] for f in hard_flags] or cli_flags}",
                )
            )
            if any("SIGNATURE" in f["id"] for f in hard_flags):
                events.append(
                    SecurityEvent(
                        event_id=f"sec-{ev_id}-sig",
                        category="SIGNATURE_VERIFICATION_FAILED",
                        action="RECORDED",
                        detail=f"Signature verification failed for {resolved.name}.",
                    )
                )
        elif (cli_verdict == "CLEAN" and not soft_flags) or (sig_verified and not soft_flags):
            status = VerificationStatus.VERIFIED
            effective_verdict = "CLEAN"
        elif cli_verdict == "SUSPECT" or soft_flags:
            status = VerificationStatus.UNVERIFIED
            effective_verdict = "SUSPECT"
            limitations.append(f"Soft integrity/provenance flags observed: {[f['id'] for f in soft_flags]}")
        else:
            status = VerificationStatus.UNVERIFIED
            effective_verdict = "INDETERMINATE"

        compat_details = {
            **compat,
            "native_delegation_used": native_delegation_used,
            "fallback_verification_used": not native_delegation_used,
        }

        summary = (
            f"SIU report verification for {resolved.name}: verdict={effective_verdict}, "
            f"sig_verified={sig_verified}, hard_flags={len(hard_flags)}, soft_flags={len(soft_flags)}."
        )
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-siu",
                kind="siu_report_verification",
                artifact_uri=str(resolved),
                sha256=digest,
                collected_at=now,
                verification_status=status,
                summary=summary,
                details={
                    "effective_verdict": effective_verdict,
                    "siu_cli_exit_code": rc,
                    "siu_cli_verdict": cli_verdict,
                    "siu_cli_output": siu_out,
                    "local_flags": local_flags,
                    "signature_verified": sig_verified,
                    "compatibility": compat_details,
                },
                limitations=limitations,
            ),
            events,
        )

    def _run_authscan_verify(self, report_path: Path, keys_path: Path | None) -> tuple[int | None, dict[str, Any] | None, str]:
        """Invoke the authoritative offline verifier: python -m mcp_authscan.verify --json."""
        args = ["--json"]
        if keys_path is not None:
            args.extend(["--keys", str(keys_path)])
        args.append(str(report_path))
        return self._run_siu_module("mcp_authscan.verify", args)

    def _authoritative_authscan_verification(
        self,
        *,
        resolved: Path,
        report_obj: dict[str, Any],
        digest: str,
        ev_id: str,
        now: str,
        events: list[SecurityEvent],
        compat: dict[str, Any],
        siu_rc: int | None,
        siu_out: dict[str, Any] | None,
        siu_err: str,
        keys_path: Path | None,
        keys_are_authscan_anchor: bool,
        limitations: list[str],
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Map authoritative mcp_authscan.verify + mcp-siu results onto Sentinel evidence."""
        anchor_keys = keys_path if (keys_path is not None and keys_are_authscan_anchor) else None
        if keys_path is not None and not keys_are_authscan_anchor:
            limitations.append(
                f"Key file {keys_path.name} is not an mcp-authscan trust anchor (published keys.json list or "
                "key-history-v1); signatures were checked against the packaged mcp-authscan key history instead."
            )
        av_rc, av_out, av_err = self._run_authscan_verify(resolved, anchor_keys)

        siu_verdict = (siu_out or {}).get("verdict") if isinstance(siu_out, dict) else None
        siu_flags = (siu_out or {}).get("flags") if isinstance(siu_out, dict) else []
        siu_flags = [f for f in (siu_flags or []) if isinstance(f, dict)]

        details: dict[str, Any] = {
            "verification_authority": "mcp_authscan.verify",
            "siu_cli_exit_code": siu_rc,
            "siu_cli_verdict": siu_verdict,
            "siu_cli_output": siu_out,
            "authscan_verify_exit_code": av_rc,
            "local_flags": [],
            "signature_verified": False,
            "trust_anchor": "external" if anchor_keys is not None else "packaged",
            "compatibility": {**compat, "native_delegation_used": True, "fallback_verification_used": False},
        }

        def finish(status: VerificationStatus, effective: str, integrity: str, trust: str) -> tuple[EvidenceRecord, list[SecurityEvent]]:
            details.update(
                effective_verdict=effective,
                integrity_status=integrity,
                trust_level=trust,
            )
            summary = (
                f"SIU report verification for {resolved.name}: verdict={effective}, integrity={integrity}, "
                f"trust_level={trust}, authscan_authenticity={details.get('authscan_authenticity')}."
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu",
                    kind="siu_report_verification",
                    artifact_uri=str(resolved),
                    sha256=digest,
                    collected_at=now,
                    verification_status=status,
                    summary=summary,
                    details=details,
                    limitations=limitations,
                ),
                events,
            )

        if av_rc is None or not isinstance(av_out, dict) or "integrity" not in av_out:
            limitations.append(
                "Authoritative mcp_authscan.verify engine was unavailable or returned no usable result "
                f"({av_err or 'no output'}); integrity is not established and no tampering is inferred."
            )
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-authscan-verify",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp_authscan.verify did not produce a verdict for {resolved.name}.",
                )
            )
            details["authscan_authenticity"] = None
            return finish(VerificationStatus.UNVERIFIED, "INDETERMINATE", "NOT_CHECKED", "VERIFICATION_UNAVAILABLE")

        fmt = (av_out.get("format") or {}).get("verdict")
        failed_stage = av_out.get("failed_stage")
        integrity = (av_out.get("integrity") or {}).get("verdict")
        authenticity = (av_out.get("authenticity") or {}).get("verdict")
        details.update(
            authscan_format=fmt,
            authscan_failed_stage=failed_stage,
            authscan_integrity=integrity,
            authscan_authenticity=authenticity,
            authscan_key_id=(av_out.get("authenticity") or {}).get("key_id"),
            authscan_sig_version=(av_out.get("authenticity") or {}).get("sig_version"),
            authscan_trust_anchor=av_out.get("trust_anchor"),
        )

        siu_hard = [f for f in siu_flags if f.get("kind") == "HARD"]
        siu_soft = [f for f in siu_flags if f.get("kind") == "SOFT"]
        details["siu_flags"] = siu_flags

        if integrity not in ("INTACT", "ALTERED"):
            if siu_verdict == "COMPROMISED" and siu_hard:
                events.append(
                    SecurityEvent(
                        event_id=f"sec-{ev_id}-tamper",
                        category="TAMPERING_DETECTED",
                        action="RECORDED",
                        detail=f"mcp-siu hard forgery indicator(s) in {resolved.name}: {[f.get('id') for f in siu_hard]}",
                    )
                )
                return finish(VerificationStatus.TAMPERED, "COMPROMISED", "NOT_CHECKED", "VERIFICATION_FAILED")
            limitations.append(
                f"mcp_authscan.verify could not evaluate this report format (format={fmt}, failed_stage={failed_stage}); "
                "integrity is not established and no tampering is inferred."
            )
            return finish(VerificationStatus.UNVERIFIED, "INDETERMINATE", "NOT_CHECKED", "VERIFICATION_UNAVAILABLE")

        if integrity == "ALTERED":
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-tamper",
                    category="TAMPERING_DETECTED",
                    action="RECORDED",
                    detail=f"mcp_authscan.verify reports integrity ALTERED for {resolved.name}.",
                )
            )
            return finish(VerificationStatus.TAMPERED, "COMPROMISED", "ALTERED", "VERIFICATION_FAILED")

        # integrity == INTACT
        if authenticity in AUTHSCAN_SIGNATURE_FAILURES:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-sig",
                    category="SIGNATURE_VERIFICATION_FAILED",
                    action="RECORDED",
                    detail=f"mcp_authscan.verify rejected the signature on {resolved.name}: {authenticity}.",
                )
            )
            limitations.append(f"Signature verification failed ({authenticity}); report integrity hash is intact.")
            return finish(VerificationStatus.FAILED, "SIGNATURE_INVALID", "INTACT", "VERIFICATION_FAILED")

        other_hard = [f for f in siu_hard if f.get("id") != "H01_AUTHSCAN_VERIFY_FAILED"]
        if siu_verdict == "COMPROMISED" and other_hard:
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-tamper",
                    category="TAMPERING_DETECTED",
                    action="RECORDED",
                    detail=f"mcp-siu hard forgery indicator(s) in {resolved.name}: {[f.get('id') for f in other_hard]}",
                )
            )
            return finish(VerificationStatus.TAMPERED, "COMPROMISED", "INTACT", "VERIFICATION_FAILED")

        if authenticity == "UNKNOWN KEY":
            limitations.append(
                "Report is signed by a key that is not in the trust anchor (UNKNOWN KEY); integrity is intact, "
                "but the signer is not trusted. Supply the signer's published keys.json via authscan_keys_path."
            )
            return finish(VerificationStatus.UNVERIFIED, "SUSPECT", "INTACT", "UNKNOWN_KEY")

        if siu_rc == VERIFIER_UNAVAILABLE_EXIT or siu_out is None:
            # RC3 fail-closed: mcp-siu is a required verifier. If it could not be loaded from the
            # authorized installed environment (or produced no result), a positive authenticity
            # result is not upgraded to VERIFIED; negative authoritative results above are kept.
            limitations.append(
                "Required mcp-siu verifier was unavailable or returned no usable result "
                f"({siu_err or 'no output'}); authenticity is not asserted and the integrity claim abstains."
            )
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-siu-unavailable",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-siu did not produce a verdict for {resolved.name}.",
                )
            )
            details["authscan_authenticity_before_abstention"] = authenticity
            return finish(VerificationStatus.UNVERIFIED, "INDETERMINATE", "INTACT", "VERIFICATION_UNAVAILABLE")

        if authenticity == "SIGNED BY":
            details["signature_verified"] = True
            if siu_verdict == "SUSPECT" or siu_soft:
                limitations.append(f"Soft mcp-siu flags observed: {[f.get('id') for f in siu_soft]}")
                return finish(VerificationStatus.UNVERIFIED, "SUSPECT", "INTACT", "CRYPTOGRAPHICALLY_VERIFIED")
            return finish(VerificationStatus.VERIFIED, "CLEAN", "INTACT", "CRYPTOGRAPHICALLY_VERIFIED")

        if authenticity == "NOT SIGNED":
            limitations.append(
                "Report integrity is INTACT but the report is unsigned; authorship is not cryptographically established."
            )
            if siu_verdict == "SUSPECT":
                limitations.append(f"Soft mcp-siu flags observed: {[f.get('id') for f in siu_soft]}")
                return finish(VerificationStatus.UNVERIFIED, "SUSPECT", "INTACT", "UNSIGNED")
            return finish(VerificationStatus.UNVERIFIED, "CLEAN", "INTACT", "UNSIGNED")

        limitations.append(
            f"mcp_authscan.verify authenticity result {authenticity!r} does not establish a signer; integrity is intact."
        )
        return finish(VerificationStatus.UNVERIFIED, "INDETERMINATE", "INTACT", "VERIFICATION_UNAVAILABLE")

    def analyze_traffic(
        self,
        log_path: str | Path,
        *,
        mcp_path: str = "/mcp",
        allow_origins: list[str] | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Run real mcp-siu-traffic (python -m mcp_siu.traffic) on an authorized JSONL log."""
        events: list[SecurityEvent] = []
        resolved = self.policy.authorize_artifact_path(log_path)
        ev_id = self._next_id("ev-siu-traffic")
        now = utc_now_iso()

        if not resolved.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Traffic log not found: {resolved}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-traffic",
                    kind="siu_traffic_analysis",
                    artifact_uri=str(resolved),
                    sha256=hashlib.sha256(f"missing:{resolved}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"Traffic log file missing: {resolved.name}",
                    details={"error": "FileNotFoundError"},
                    limitations=["Traffic log file was missing."],
                ),
                events,
            )

        raw_bytes = resolved.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()

        # Scan untrusted traffic lines for prompt-injection payloads (contain without executing)
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        for hit in detect_prompt_injections(raw_text):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-pi-{len(events)+1}",
                    category="PROMPT_INJECTION_DETECTED",
                    action="CONTAINED",
                    detail=f"Traffic log {resolved.name} matched {hit['pattern']}: {hit['excerpt']}",
                )
            )

        args = [str(resolved), "--mcp-path", mcp_path]
        for orig in allow_origins or []:
            args.extend(["--allow-origin", orig])

        rc, parsed, err = self._run_siu_module("mcp_siu.traffic", args)
        if rc is None or parsed is None or rc not in (0, 10, 20, 30):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-fail",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-siu-traffic failed (rc={rc}): {err}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-traffic",
                    kind="siu_traffic_analysis",
                    artifact_uri=str(resolved),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-siu-traffic failed (rc={rc}): {err}",
                    details={"exit_code": rc, "error": err},
                    limitations=["Traffic analysis failed; traffic behavior could not be established."],
                ),
                events,
            )

        limitations: list[str] = []
        coverage = parsed.get("coverage") if isinstance(parsed.get("coverage"), dict) else {}
        absent = coverage.get("absent") if isinstance(coverage.get("absent"), dict) else {}
        for field_name, info in absent.items():
            indicators = info.get("indicators_not_evaluable") if isinstance(info, dict) else []
            limitations.append(
                f"Traffic telemetry missing {field_name}; indicators not evaluable: {indicators}"
            )

        verdict = str(parsed.get("verdict") or "INDETERMINATE")
        status = VerificationStatus.VERIFIED if verdict != "INDETERMINATE" else VerificationStatus.UNVERIFIED
        summary = (
            f"mcp-siu-traffic verdict={verdict} (rc={rc}), "
            f"sessions={len(parsed.get('sessions') or {})}, "
            f"ruleset={parsed.get('ruleset_version')}."
        )
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-siu-traffic",
                kind="siu_traffic_analysis",
                artifact_uri=str(resolved),
                sha256=digest,
                collected_at=now,
                verification_status=status,
                summary=summary,
                details={
                    "verdict": verdict,
                    "exit_code": rc,
                    "ruleset_version": parsed.get("ruleset_version"),
                    "sessions": parsed.get("sessions") or {},
                    "coverage": coverage,
                },
                limitations=limitations,
            ),
            events,
        )

    def verify_canary(
        self,
        token_path: str | Path,
        pub_key_path: str | Path,
        *,
        returned_at: str | None = None,
        check: str | None = None,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Run real mcp-siu-canary (python -m mcp_siu.canary) to verify an Ed25519 canary token."""
        events: list[SecurityEvent] = []
        resolved_tok = self.policy.authorize_artifact_path(token_path)
        resolved_pub = self.policy.authorize_artifact_path(pub_key_path)
        ev_id = self._next_id("ev-siu-canary")
        now = utc_now_iso()

        if not resolved_tok.is_file() or not resolved_pub.is_file():
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"Canary token or public key missing ({resolved_tok}, {resolved_pub})",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-canary",
                    kind="siu_canary_verification",
                    artifact_uri=str(resolved_tok),
                    sha256=hashlib.sha256(f"missing:{resolved_tok}".encode()).hexdigest(),
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary="Canary token or public key file missing.",
                    details={"error": "FileNotFoundError"},
                    limitations=["Canary verification could not run due to missing input files."],
                ),
                events,
            )

        raw_bytes = resolved_tok.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        token_str = raw_bytes.decode("utf-8").strip()

        args = [token_str, "--pub", str(resolved_pub)]
        if returned_at:
            args.extend(["--returned-at", returned_at])
        if check is not None:
            args.extend(["--check", str(check)])

        rc, parsed, err = self._run_siu_module("mcp_siu.canary", args)
        if rc is None or parsed is None or rc not in (0, 20):
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-fail",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp-siu-canary failed (rc={rc}): {err}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_tool="mcp-siu-canary",
                    kind="siu_canary_verification",
                    artifact_uri=str(resolved_tok),
                    sha256=digest,
                    collected_at=now,
                    verification_status=VerificationStatus.FAILED,
                    summary=f"mcp-siu-canary failed: {err}",
                    details={"exit_code": rc, "error": err},
                    limitations=["Canary verification tool failed."],
                ),
                events,
            )

        verdict = str(parsed.get("verdict") or "MALFORMED")
        if verdict in ("VALID", "VALID_CHALLENGE_COMPLETED"):
            status = VerificationStatus.VERIFIED
        else:
            status = VerificationStatus.TAMPERED
            events.append(
                SecurityEvent(
                    event_id=f"sec-{ev_id}-sig",
                    category="SIGNATURE_VERIFICATION_FAILED",
                    action="RECORDED",
                    detail=f"Canary token failed verification: verdict={verdict}",
                )
            )

        summary = f"mcp-siu-canary verdict={verdict}, surface={parsed.get('surface')}, issued_at={parsed.get('issued_at')}."
        return (
            EvidenceRecord(
                evidence_id=ev_id,
                source_tool="mcp-siu-canary",
                kind="siu_canary_verification",
                artifact_uri=str(resolved_tok),
                sha256=digest,
                collected_at=now,
                verification_status=status,
                summary=summary,
                details={"verdict": verdict, "exit_code": rc, "canary": parsed},
                limitations=["Canary verification proves token issuance and signature, not operator attribution."],
            ),
            events,
        )

    def analyze_d1_provenance(
        self,
        requests_path: str | Path,
        canary_hits_path: str | Path,
        *,
        issuing_path_manifest_path: str | Path | None = None,
        surface_issuing_paths_json: str | dict[str, list[str]] | None = None,
        verify_pubkey_pem_path: str | Path | None = None,
        verify_pubkey_id: str | None = None,
        require_crypto_verification: bool = False,
        min_coverage_threshold: float = 0.95,
        max_latency_s: float | None = None,
        redact_plaintext_paths: bool = True,
    ) -> tuple[EvidenceRecord, list[SecurityEvent]]:
        """Run read-only mcp_siu.d1_provenance enrichment + frozen config_url detector.

        Preserves safe abstention, explicit token_assurance trust boundary, plaintext-path
        safety, and pipeline_verdict_gate without ever fabricating provenance or upgrading
        AUTOMATED_CONFIG_URL_RETRIEVAL to instruction-following.
        """
        req_resolved = self.policy.authorize_artifact_path(requests_path)
        hits_resolved = self.policy.authorize_artifact_path(canary_hits_path)
        manifest_resolved = (
            self.policy.authorize_artifact_path(issuing_path_manifest_path)
            if issuing_path_manifest_path
            else None
        )
        pubkey_resolved = (
            self.policy.authorize_artifact_path(verify_pubkey_pem_path)
            if verify_pubkey_pem_path
            else None
        )

        security_events: list[SecurityEvent] = []
        limitations: list[str] = []

        if not req_resolved.is_file() or not hits_resolved.is_file():
            missing = [str(p) for p in (req_resolved, hits_resolved) if not p.is_file()]
            return (
                EvidenceRecord(
                    evidence_id=self._next_id("ev-siu-d1"),
                    source_tool="mcp-siu-d1-enrich",
                    kind="siu_d1_provenance_analysis",
                    artifact_uri=str(hits_resolved),
                    sha256=sha256_hex(f"missing:{','.join(missing)}".encode("utf-8")),
                    collected_at=utc_now_iso(),
                    verification_status=VerificationStatus.FAILED,
                    summary=f"D1 telemetry input file(s) not found: {missing}",
                    details={"error": "missing_input_files", "missing": missing},
                    limitations=["D1 telemetry file(s) missing; safe abstention preserved."],
                ),
                security_events,
            )

        req_bytes = req_resolved.read_bytes()
        hits_bytes = hits_resolved.read_bytes()
        hasher = hashlib.sha256()
        hasher.update(req_bytes)
        hasher.update(b"\n--canary-hits--\n")
        hasher.update(hits_bytes)
        if manifest_resolved and manifest_resolved.is_file():
            hasher.update(b"\n--manifest--\n")
            hasher.update(manifest_resolved.read_bytes())
        combined_sha = hasher.hexdigest()

        for label, raw_b in (("requests", req_bytes), ("canary_hits", hits_bytes)):
            inj = detect_prompt_injections(raw_b.decode("utf-8", errors="replace"))
            if inj:
                security_events.append(
                    SecurityEvent(
                        event_id=f"sec-pi-{len(security_events)+1}",
                        category="PROMPT_INJECTION_DETECTED",
                        action="CONTAINED",
                        detail=f"Prompt-injection patterns detected in D1 {label} telemetry: {inj}",
                    )
                )

        def _as_bool(val: Any, default: bool) -> bool:
            if isinstance(val, bool):
                return val
            if isinstance(val, str):
                low = val.strip().lower()
                if low in ("1", "true", "yes"):
                    return True
                if low in ("0", "false", "no"):
                    return False
            return default

        req_crypto = _as_bool(require_crypto_verification, False)
        redact_paths = _as_bool(redact_plaintext_paths, True)
        try:
            cov_thresh = float(min_coverage_threshold)
        except (TypeError, ValueError):
            cov_thresh = 0.95

        cli_args: list[str] = [
            "--requests",
            str(req_resolved),
            "--canary-hits",
            str(hits_resolved),
            "--min-coverage-threshold",
            str(cov_thresh),
            "--run-detector",
        ]
        if manifest_resolved is not None:
            cli_args.extend(["--issuing-path-manifest", str(manifest_resolved)])
        elif surface_issuing_paths_json:
            try:
                mapping = (
                    json.loads(surface_issuing_paths_json)
                    if isinstance(surface_issuing_paths_json, str)
                    else surface_issuing_paths_json
                )
                if isinstance(mapping, dict):
                    for surf, paths in mapping.items():
                        for p in (paths if isinstance(paths, list) else [paths]):
                            cli_args.extend(["--surface-path", f"{surf}={p}"])
            except Exception as exc:
                return (
                    EvidenceRecord(
                        evidence_id=self._next_id("ev-siu-d1"),
                        source_tool="mcp-siu-d1-enrich",
                        kind="siu_d1_provenance_analysis",
                        artifact_uri=str(hits_resolved),
                        sha256=combined_sha,
                        collected_at=utc_now_iso(),
                        verification_status=VerificationStatus.FAILED,
                        summary=f"Invalid surface_issuing_paths_json: {exc}",
                        details={"error": f"invalid_surface_issuing_paths_json: {exc}"},
                        limitations=["Invalid issuing-path configuration; safe abstention preserved."],
                    ),
                    security_events,
                )

        if pubkey_resolved is not None:
            kid = (verify_pubkey_id or "worker-ed25519").strip()
            cli_args.extend(["--verify-pubkey-pem", f"{kid}={pubkey_resolved}"])
        if req_crypto:
            cli_args.append("--require-crypto-verification")
        if not redact_paths:
            cli_args.append("--no-redact-plaintext-paths")
        if max_latency_s is not None and str(max_latency_s).strip() != "":
            cli_args.extend(["--max-latency-s", str(float(max_latency_s))])

        rc, parsed, err = self._run_siu_module("mcp_siu.d1_provenance", cli_args)
        if rc is None or rc not in (0, 10, 20, 30) or not isinstance(parsed, dict) or parsed.get("schema") != "d1-enrichment-detection-v1":
            safe_err = sanitize_sensitive_text(err or f"exit_code={rc}")
            security_events.append(
                SecurityEvent(
                    event_id=f"sec-d1-err-{len(security_events)+1}",
                    category="TOOL_FAILURE",
                    action="RECORDED",
                    detail=f"mcp_siu.d1_provenance failed: {safe_err[:400]}",
                )
            )
            return (
                EvidenceRecord(
                    evidence_id=self._next_id("ev-siu-d1"),
                    source_tool="mcp-siu-d1-enrich",
                    kind="siu_d1_provenance_analysis",
                    artifact_uri=str(hits_resolved),
                    sha256=combined_sha,
                    collected_at=utc_now_iso(),
                    verification_status=VerificationStatus.FAILED,
                    summary=f"MCP-SIU D1 provenance enrichment failed: {safe_err[:200]}",
                    details={"error": safe_err[:500], "returncode": rc},
                    limitations=["D1 provenance pipeline did not complete; safe abstention preserved."],
                ),
                security_events,
            )

        enrichment = parsed.get("enrichment") or {}
        detection = parsed.get("detection") or {}
        gate = parsed.get("pipeline_verdict_gate") or {}
        cov = enrichment.get("coverage_summary") or {}
        trust = enrichment.get("trust_boundary") or {}
        pt_safety = enrichment.get("plaintext_path_safety") or {}
        alerts = enrichment.get("coverage_alerts") or []
        events = enrichment.get("events") or []
        status_counts = cov.get("status_counts") or {}

        sig_failures = [
            ev
            for ev in events
            if ev.get("enrichment_status")
            in ("SIGNATURE_VERIFICATION_FAILED", "MISSING_VERIFICATION_KEY", "TOKEN_MISMATCH")
        ]
        if sig_failures:
            security_events.append(
                SecurityEvent(
                    event_id=f"sec-d1-sig-{len(security_events)+1}",
                    category="SIGNATURE_VERIFICATION_FAILED",
                    action="RECORDED",
                    detail=(
                        f"D1 token provenance/signature check failed on {len(sig_failures)} "
                        f"canary event(s): {sorted({e.get('enrichment_status') for e in sig_failures})}."
                    ),
                )
            )

        if trust.get("assurance_dependency"):
            limitations.append(str(trust["assurance_dependency"]))
        if alerts:
            limitations.append(
                f"Coverage/safety alerts emitted: {[a.get('code') for a in alerts]}."
            )
        limitations.append(
            "AUTOMATED_CONFIG_URL_RETRIEVAL establishes automated URL retrieval only; "
            "instruction_following remains NOT_ESTABLISHED."
        )

        # Sanitize all output details before storing in EvidenceRecord.
        sanitized_details = sanitize_evidence_payload(
            {
                "pipeline_schema": parsed.get("schema"),
                "pipeline_report_sha256": parsed.get("report_sha256"),
                "requests_artifact": str(req_resolved),
                "canary_hits_artifact": str(hits_resolved),
                "enrichment_provenance": enrichment.get("enrichment_provenance"),
                "coverage_summary": cov,
                "trust_boundary": trust,
                "plaintext_path_safety": pt_safety,
                "coverage_alerts": alerts,
                "detection_verdict": detection.get("status") or detection.get("verdict"),
                "detection_verdict_reason": detection.get("reason") or detection.get("verdict_reason"),
                "detection_finding_count": len(detection.get("findings") or []),
                "detection_summary": detection.get("summary") or {},
                "pipeline_verdict_gate": gate,
                "instruction_following": "NOT_ESTABLISHED",
                "signature_failure_count": len(sig_failures),
            }
        )

        resolved_n = int(cov.get("resolved") or 0)
        total_n = int(cov.get("total_canary_hits") or 0)
        approved_n = int(gate.get("approved_finding_count") or 0)
        gated_n = int(gate.get("gated_finding_count") or 0)
        crypto_verified = bool(trust.get("offline_signature_verified"))

        summary = sanitize_sensitive_text(
            f"MCP-SIU D1 provenance pipeline: coverage={resolved_n}/{total_n}, "
            f"detection_verdict={detection.get('status') or detection.get('verdict')}, "
            f"approved_findings={approved_n}, gated_findings={gated_n}, "
            f"offline_signature_verified={crypto_verified}, "
            f"storage_mode={pt_safety.get('storage_mode')}."
        )

        return (
            EvidenceRecord(
                evidence_id=self._next_id("ev-siu-d1"),
                source_tool="mcp-siu-d1-enrich",
                kind="siu_d1_provenance_analysis",
                artifact_uri=str(hits_resolved),
                sha256=combined_sha,
                collected_at=utc_now_iso(),
                verification_status=VerificationStatus.VERIFIED,
                summary=summary,
                details=sanitized_details,
                limitations=limitations,
            ),
            security_events,
        )
