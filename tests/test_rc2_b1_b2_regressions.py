"""Regression tests for release blockers B1 (packaged resources) and B2 (AuthScan verification)."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from vata_sentinel.adapters.siu import MCPSIUAdapter
from vata_sentinel.cli import (
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_VERIFICATION_FAILED,
    main as cli_main,
)
from vata_sentinel.reporting.signing import load_public_keys
from vata_sentinel.security import TargetAuthorizationPolicy

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "authscan"
UNSIGNED = FIXTURES / "authscan_1.1.61_loopback_fixture_report.json"
SIGNED = FIXTURES / "authscan_1.1.56_loopback_signed_v6.json"
AUTHSCAN_KEYS = FIXTURES / "test-keys.json"
DEMO = REPO_ROOT / "examples" / "synthetic_incident"

def _has(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


needs_authscan_engine = pytest.mark.skipif(
    not (_has("mcp_authscan.verification") and _has("mcp_siu")),
    reason="authoritative mcp_authscan.verify engine (>=1.1.61) and mcp-siu required",
)


def _adapter(root: Path) -> MCPSIUAdapter:
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(root), str(DEMO)), allow_private_targets=True)
    return MCPSIUAdapter(policy)


def _stage(tmp_path: Path, src: Path, name: str | None = None) -> Path:
    dst = tmp_path / (name or src.name)
    shutil.copy(src, dst)
    return dst


def _mutate(src: Path, dst: Path, fn) -> Path:
    data = copy.deepcopy(json.loads(src.read_text(encoding="utf-8")))
    fn(data)
    dst.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return dst


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src") + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.run(
        [sys.executable, "-m", "vata_sentinel.cli", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        env=env,
        timeout=180,
        check=False,
    )


# ---------------------------------------------------------------- B2: AuthScan verification


@needs_authscan_engine
def test_genuine_unsigned_authscan_1161_report_is_intact_unsigned_never_tampered(tmp_path: Path) -> None:
    rec, events = _adapter(tmp_path).verify_authscan_report(_stage(tmp_path, UNSIGNED))
    assert rec.verification_status.value != "TAMPERED"
    assert rec.details["integrity_status"] == "INTACT"
    assert rec.details["trust_level"] == "UNSIGNED"
    assert rec.details["authscan_authenticity"] == "NOT SIGNED"
    assert rec.details["effective_verdict"] != "COMPROMISED"
    assert rec.details["verification_authority"] == "mcp_authscan.verify"
    assert not any(e.category == "TAMPERING_DETECTED" for e in events)


@needs_authscan_engine
def test_genuine_signed_authscan_report_with_real_key_list_is_cryptographically_verified(tmp_path: Path) -> None:
    keys = load_public_keys(AUTHSCAN_KEYS)  # published keys.json list form
    assert len(keys) == 1
    rec, events = _adapter(tmp_path).verify_authscan_report(
        _stage(tmp_path, SIGNED), keys_path=_stage(tmp_path, AUTHSCAN_KEYS)
    )
    assert rec.verification_status.value == "VERIFIED"
    assert rec.details["integrity_status"] == "INTACT"
    assert rec.details["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"
    assert rec.details["authscan_authenticity"] == "SIGNED BY"
    assert rec.details["signature_verified"] is True
    assert events == []


@needs_authscan_engine
def test_signed_authscan_report_with_unknown_key_is_distinguished_not_tampered(tmp_path: Path) -> None:
    rec, events = _adapter(tmp_path).verify_authscan_report(_stage(tmp_path, SIGNED))
    assert rec.verification_status.value == "UNVERIFIED"
    assert rec.details["integrity_status"] == "INTACT"
    assert rec.details["trust_level"] == "UNKNOWN_KEY"
    assert rec.details["signature_verified"] is False
    assert not any(e.category == "TAMPERING_DETECTED" for e in events)

    other = tmp_path / "other-keys.json"
    other.write_text(json.dumps([{"key_id": "someone-else", "alg": "ed25519",
                                  "public_key": json.loads(AUTHSCAN_KEYS.read_text())[0]["public_key"]}]))
    rec2, _ = _adapter(tmp_path).verify_authscan_report(_stage(tmp_path, SIGNED), keys_path=other)
    assert rec2.details["trust_level"] == "UNKNOWN_KEY"
    assert rec2.verification_status.value != "TAMPERED"


@needs_authscan_engine
@pytest.mark.parametrize("source", [UNSIGNED, SIGNED])
def test_genuinely_altered_authscan_report_is_tampered(tmp_path: Path, source: Path) -> None:
    def alter(d: dict) -> None:
        for p in d["probes"]:
            if p.get("status") in ("PASS", "FAIL"):
                p["status"] = "FAIL" if p["status"] == "PASS" else "PASS"
                return
        d["target"] = d["target"] + "/altered"

    altered = _mutate(source, tmp_path / "altered.json", alter)
    rec, events = _adapter(tmp_path).verify_authscan_report(altered, keys_path=_stage(tmp_path, AUTHSCAN_KEYS))
    assert rec.verification_status.value == "TAMPERED"
    assert rec.details["integrity_status"] == "ALTERED"
    assert rec.details["effective_verdict"] == "COMPROMISED"
    assert any(e.category == "TAMPERING_DETECTED" for e in events)


@needs_authscan_engine
def test_altered_declared_report_hash_is_tampered(tmp_path: Path) -> None:
    def alter(d: dict) -> None:
        h = d["report_hash"]
        d["report_hash"] = ("0" if h[0] != "0" else "1") + h[1:]

    altered = _mutate(UNSIGNED, tmp_path / "hash_altered.json", alter)
    rec, _ = _adapter(tmp_path).verify_authscan_report(altered)
    assert rec.verification_status.value == "TAMPERED"


@needs_authscan_engine
def test_forged_signature_is_signature_invalid_not_verified(tmp_path: Path) -> None:
    def forge(d: dict) -> None:
        v = d["signature"]["value"]
        d["signature"]["value"] = ("A" if v[0] != "A" else "B") + v[1:]

    forged = _mutate(SIGNED, tmp_path / "forged.json", forge)
    rec, events = _adapter(tmp_path).verify_authscan_report(forged, keys_path=_stage(tmp_path, AUTHSCAN_KEYS))
    assert rec.verification_status.value == "FAILED"
    assert rec.details["effective_verdict"] == "SIGNATURE_INVALID"
    assert rec.details["trust_level"] == "VERIFICATION_FAILED"
    assert rec.details["signature_verified"] is False
    assert any(e.category == "SIGNATURE_VERIFICATION_FAILED" for e in events)


@needs_authscan_engine
def test_signed_report_checked_with_wrong_trusted_key_is_not_verified(tmp_path: Path) -> None:
    # Same key_id, different public key bytes -> signature cannot verify.
    import base64

    entry = json.loads(AUTHSCAN_KEYS.read_text())[0]
    wrong = tmp_path / "wrong-keys.json"
    wrong.write_text(json.dumps([{"key_id": entry["key_id"], "alg": "ed25519",
                                  "public_key": base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode()}]))
    rec, _ = _adapter(tmp_path).verify_authscan_report(_stage(tmp_path, SIGNED), keys_path=wrong)
    assert rec.verification_status.value != "VERIFIED"
    assert rec.details["signature_verified"] is False
    assert rec.details["trust_level"] != "CRYPTOGRAPHICALLY_VERIFIED"


@needs_authscan_engine
def test_malformed_authscan_report_json_is_failed_evidence_without_crash(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    rec, _ = _adapter(tmp_path).verify_authscan_report(bad)
    assert rec.verification_status.value == "FAILED"


def _manifest(tmp_path: Path, report: str, claim_type: str, keys: str | None, target: str) -> Path:
    artifacts: dict = {"authscan_reports": [report]}
    if keys:
        artifacts["authscan_keys_path"] = keys
    manifest = {
        "incident_id": "RC2-AUTHSCAN",
        "summary": "rc2 regression",
        "authorization_scope": {
            "allowed_targets": [target],
            "allowed_hosts": ["127.0.0.1"],
            "allowed_artifact_roots": ["."],
            "allow_private_targets": True,
            "read_only": True,
        },
        "artifacts": artifacts,
        "claims": [
            {
                "claim_id": "C1",
                "claim": "The AuthScan report is authentic and untampered.",
                "claim_type": claim_type,
                "expected_artifact": report,
                "parameters": {},
            }
        ],
    }
    path = tmp_path / f"manifest_{Path(report).stem}_{claim_type}.json"
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return path


def _investigate(manifest: Path, cwd: Path) -> tuple[int, dict]:
    proc = _run_cli(["investigate", str(manifest), "--out-json", str(cwd / "out.json")], cwd)
    assert "Traceback" not in proc.stderr, proc.stderr
    return proc.returncode, json.loads((cwd / "out.json").read_text(encoding="utf-8"))


@needs_authscan_engine
def test_end_to_end_integrity_claims_for_signed_unsigned_altered_and_forged(tmp_path: Path) -> None:
    _stage(tmp_path, UNSIGNED)
    _stage(tmp_path, SIGNED)
    _stage(tmp_path, AUTHSCAN_KEYS)

    def verdict(report: str, keys: str | None) -> tuple[str, list[str]]:
        rc, out = _investigate(_manifest(tmp_path, report, "report_integrity", keys, "http://127.0.0.1:8766/mcp"), tmp_path)
        assert rc == EXIT_OK
        f = out["qualified_findings"][0]
        siu = [e for e in out["evidence_items"] if e["kind"] == "siu_report_verification"]
        return f["verdict"], [e["verification_status"] for e in siu]

    v, statuses = verdict(SIGNED.name, AUTHSCAN_KEYS.name)
    assert v == "SUPPORTED", (v, statuses)
    v, statuses = verdict(UNSIGNED.name, None)
    assert v == "NOT_ESTABLISHED" and "TAMPERED" not in statuses
    v, statuses = verdict(SIGNED.name, None)
    assert v == "NOT_ESTABLISHED" and "TAMPERED" not in statuses

    def alter(d: dict) -> None:
        d["target"] = d["target"] + "/altered"

    _mutate(SIGNED, tmp_path / "altered_signed.json", alter)
    v, statuses = verdict("altered_signed.json", AUTHSCAN_KEYS.name)
    assert v == "CONTRADICTED" and "TAMPERED" in statuses

    def forge(d: dict) -> None:
        s = d["signature"]["value"]
        d["signature"]["value"] = ("A" if s[0] != "A" else "B") + s[1:]

    _mutate(SIGNED, tmp_path / "forged_signed.json", forge)
    v, _ = verdict("forged_signed.json", AUTHSCAN_KEYS.name)
    assert v == "CONTRADICTED"


@needs_authscan_engine
def test_unsigned_authscan_finding_claim_is_not_flagged_tampered(tmp_path: Path) -> None:
    _stage(tmp_path, UNSIGNED)
    rc, out = _investigate(
        _manifest(tmp_path, UNSIGNED.name, "authscan_finding", None, "http://127.0.0.1:18771/mcp"), tmp_path
    )
    assert rc == EXIT_OK
    assert not any(e["category"] == "TAMPERING_DETECTED" for e in out["security_events"])
    assert all(e["verification_status"] != "TAMPERED" for e in out["evidence_items"])


# ---------------------------------------------------------------- B1: packaged resources, neutral cwd


def test_packaged_resources_match_repository_copies() -> None:
    pkg = REPO_ROOT / "src" / "vata_sentinel" / "data"
    assert (pkg / "schemas" / "investigation_report.schema.json").read_bytes() == (
        REPO_ROOT / "schemas" / "investigation_report.schema.json"
    ).read_bytes()
    src_demo = DEMO
    dst_demo = pkg / "examples" / "synthetic_incident"
    for f in src_demo.rglob("*"):
        if f.is_file():
            assert (dst_demo / f.relative_to(src_demo)).read_bytes() == f.read_bytes(), f


def test_cli_workflows_from_neutral_directory(tmp_path: Path) -> None:
    neutral = tmp_path / "neutral"
    neutral.mkdir()
    proc = _run_cli(["--help"], neutral)
    assert proc.returncode == 0

    proc = _run_cli(["demo", "--out-dir", str(neutral / "demo_run")], neutral)
    assert proc.returncode == EXIT_OK, proc.stderr
    report = json.loads((neutral / "demo_run" / "signed_investigation_report.json").read_text())
    verdicts = {f["claim_id"]: f["verdict"] for f in report["qualified_findings"]}
    assert verdicts == {
        "CLAIM-01": "SUPPORTED",
        "CLAIM-02": "SUPPORTED",
        "CLAIM-03": "CONTRADICTED",
        "CLAIM-04": "NOT_ESTABLISHED",
    }

    pub = DEMO / "keys" / "operator.pub.json"
    proc = _run_cli(["verify-report", str(neutral / "demo_run" / "signed_investigation_report.json"), "--pub", str(pub)], neutral)
    assert proc.returncode == EXIT_OK, proc.stdout + proc.stderr
    assert json.loads(proc.stdout)["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"

    proc = _run_cli(
        ["investigate", str(DEMO / "incident_manifest.json"), "--sign-key", str(DEMO / "keys" / "operator.key"),
         "--key-id", "vata-demo-operator-1", "--case-dir", str(neutral / "case")],
        neutral,
    )
    assert proc.returncode == EXIT_OK, proc.stderr
    proc = _run_cli(["verify", "--case-dir", str(neutral / "case"), "--pub", str(pub)], neutral)
    assert proc.returncode == EXIT_OK, proc.stdout + proc.stderr

    archived = REPO_ROOT / "validation" / "live_grok_signed_report.json"
    proc = _run_cli(["verify-report", str(archived), "--pub", str(REPO_ROOT / "validation" / "operator.pub.json")], neutral)
    assert proc.returncode == EXIT_OK, proc.stdout + proc.stderr


def test_cli_verify_input_errors_are_structured_with_documented_exit_codes(tmp_path: Path) -> None:
    neutral = tmp_path / "neutral"
    neutral.mkdir()
    proc = _run_cli(["demo", "--out-dir", str(neutral / "demo_run")], neutral)
    assert proc.returncode == EXIT_OK, proc.stderr
    good = neutral / "demo_run" / "signed_investigation_report.json"
    pub = DEMO / "keys" / "operator.pub.json"

    malformed = neutral / "malformed.json"
    malformed.write_text("{not json", encoding="utf-8")
    not_object = neutral / "list.json"
    not_object.write_text("[1, 2]", encoding="utf-8")
    bad_schema = neutral / "bad_schema.json"
    bad_schema.write_text("{oops", encoding="utf-8")

    cases = [
        (["verify-report", str(neutral / "missing.json"), "--pub", str(pub)], EXIT_INVALID_INPUT),
        (["verify-report", str(malformed), "--pub", str(pub)], EXIT_INVALID_INPUT),
        (["verify-report", str(not_object), "--pub", str(pub)], EXIT_INVALID_INPUT),
        (["verify-report", str(good), "--pub", str(neutral / "missing.pub.json")], EXIT_INVALID_INPUT),
        (["verify-report", str(good), "--pub", str(pub), "--schema", str(neutral / "nope.schema.json")], EXIT_INVALID_INPUT),
        (["verify-report", str(good), "--pub", str(pub), "--schema", str(bad_schema)], EXIT_INVALID_INPUT),
        (["verify", "--case-dir", str(neutral / "missing_case"), "--pub", str(pub)], EXIT_INVALID_INPUT),
        (["verify", "--pub", str(pub)], EXIT_INVALID_INPUT),
        (["investigate", str(malformed)], EXIT_INVALID_INPUT),
    ]
    for args, expected in cases:
        proc = _run_cli(args, neutral)
        assert proc.returncode == expected, (args, proc.returncode, proc.stderr)
        assert "Traceback" not in proc.stderr, (args, proc.stderr)
        payload = json.loads(proc.stderr)
        assert payload["ok"] is False and payload["exit_code"] == expected

    tampered = json.loads(good.read_text())
    tampered["incident_id"] = tampered["incident_id"] + "-x"
    tpath = neutral / "tampered.json"
    tpath.write_text(json.dumps(tampered), encoding="utf-8")
    proc = _run_cli(["verify-report", str(tpath), "--pub", str(pub)], neutral)
    assert proc.returncode == EXIT_VERIFICATION_FAILED
    assert "Traceback" not in proc.stderr
