"""Verification-pass behavior: auth posture, unbound artifact disclosure, caller-asserted source fields."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from vata_sentinel.cli import main
from vata_sentinel.deployment_evidence import UNBOUND_NOTE, summarize_authscan_report
from vata_sentinel.patched_verification import evaluate_patched_claim

from test_deployment_evidence import (  # noqa: F401  (reuse synthetic builders)
    REGISTRY as DEP_REGISTRY,
    REPO_URL as DEP_REPO,
    _gen_keypair as _dep_keys,
    _make_repo_and_tgz,
)
from test_patched_verification import (
    FIXED_CODE,
    PKG_JSON,
    REGISTRY,
    REPO_URL,
    VULN_CODE,
    _make_git_repo,
    _make_npm_tgz,
    _sha256,
)

DEP_CASES = json.loads((Path(__file__).parent / "fixtures" / "deployment_evidence" / "verification_cases.json").read_text())["cases"]
PATCH_CASES = json.loads((Path(__file__).parent / "fixtures" / "patched_verification" / "verification_cases.json").read_text())["cases"]
UITARS = Path("/workspace/vata-standout-2026-12-29/ui-tars/results")


def _report(path: Path, scenario: str) -> Path:
    base: dict = {
        "schema_version": 3,
        "target": "http://127.0.0.1:8089/mcp",
        "scan_mode": "LIVE_ENDPOINT_ASSESSMENT",
        "exit_code": 0,
        "findings": [],
        "probes": [{"probe_id": 14, "name": "rate limiting", "status": "EXCLUDED", "limitation": "no request budget"}],
    }
    if scenario == "loopback_zero_auth_discovery":
        # Shape of the fixed UI-TARS loopback report: reachable on loopback, no credential.
        base["exit_code"] = 1
        base["discovery_status"] = "ZERO_AUTH_DETECTED"
        base["findings"] = [{"rule": "ZERO-AUTH", "severity": "HIGH"}]
    elif scenario == "forbidden_403_only":
        base["probes"].append({"probe_id": 13, "name": "origin check", "status": "PASS", "http_status": 403, "detail": "origin rejected"})
    elif scenario == "static_source":
        base["scan_mode"] = "SOURCE_CODE_ASSESSMENT"
        base["target"] = "fixtures/clean_app"
        base["probes"].append({"probe_id": 13, "name": "static", "status": "PASS", "http_status": 401})
    elif scenario == "live_401_status":
        base["exit_code"] = 5
        base["probes"].append({"probe_id": 13, "name": "cross-origin read", "status": "EXCLUDED", "http_status": 401})
    else:
        raise AssertionError(scenario)
    path.write_text(json.dumps(base), encoding="utf-8")
    return path


@pytest.mark.parametrize("case", DEP_CASES, ids=lambda c: c["id"])
def test_auth_posture_and_unbound_note(tmp_path: Path, case: dict, capsys):
    from vata_sentinel.patched_verification import sign_patched_verdict

    priv, _trusted, kf, pf = _dep_keys(tmp_path)
    auth = _report(tmp_path / "authscan.json", case["auth_scenario"])
    repo, commit, tgz = _make_repo_and_tgz(tmp_path, FIXED_CODE)
    advisory = {
        "schema": "vata-advisory-fix-v1", "advisory_id": "ADV-2026-9999", "ecosystem": "npm",
        "package": "demo-mcp", "expected_repo": DEP_REPO, "fix_commit": commit,
        "fix_files": [{"source_path": "server.js", "fixed_sha256": hashlib.sha256(FIXED_CODE).hexdigest()}],
    }
    evidence = {
        "schema": "vata-patched-evidence-v1",
        "artifact": {"ecosystem": "npm", "registry": DEP_REGISTRY, "package": "demo-mcp", "version": "1.2.4",
                     "registry_sha256": hashlib.sha256(tgz.read_bytes()).hexdigest()},
        "retained_archive": str(tgz),
        "source": {"repo_url": DEP_REPO, "repo_path": str(repo), "candidate_commit": commit},
    }
    ev_p, adv_p = tmp_path / "ev.json", tmp_path / "adv.json"
    ev_p.write_text(json.dumps(evidence)); adv_p.write_text(json.dumps(advisory))
    check = evaluate_patched_claim(ev_p, adv_p, expected_registry=DEP_REGISTRY, expected_repo=DEP_REPO)
    pv = sign_patched_verdict(check, claim="deploy-claim", valid_until="2099-01-01T00:00:00Z", private_key_b64=priv, key_id="deploy-key")
    pv_path = tmp_path / "pv.json"
    pv_path.write_text(json.dumps(pv))
    pack_path = tmp_path / "pack.json"
    rc = main([
        "combine-deployment-evidence", "--deployment", "prod-mcp-1", "--authscan-report", str(auth),
        "--patched-verdict", str(pv_path), "--artifact", str(tgz), "--pub", str(pf),
        "--expected-registry", DEP_REGISTRY, "--expected-repo", DEP_REPO, "--expected-claim", "deploy-claim",
        "--expected-advisory", "ADV-2026-9999", "--valid-until", "2099-01-01T00:00:00Z",
        "--sign-key", str(kf), "--key-id", "deploy-key", "--out", str(pack_path),
    ])
    assert rc == 0
    pack = json.loads(pack_path.read_text())
    assert pack["authscan"]["auth_posture"] == case["expected_auth_posture"]
    assert pack["deployment_verdict"] == case["expected_deployment_verdict"]
    assert UNBOUND_NOTE in pack["not_checked"]
    capsys.readouterr()
    rc_v = main(["verify-deployment-evidence", str(pack_path), "--pub", str(pf), "--expected-deployment", "prod-mcp-1"])
    assert rc_v == case["expected_exit"]


@pytest.mark.skipif(not UITARS.is_dir(), reason="UI-TARS lab reports not present on this machine")
@pytest.mark.parametrize("name,expected", [
    ("authscan_fixed_src_loopback.json", "CREDENTIAL_NOT_REQUIRED"),
    ("authscan_vuln_npm_loopback.json", "CREDENTIAL_NOT_REQUIRED"),
    ("authscan_clean_control_loopback.json", "CREDENTIAL_REQUIRED"),
])
def test_real_ui_tars_reports(name: str, expected: str):
    summary, _ = summarize_authscan_report(UITARS / name)
    assert summary["auth_posture"] == expected


@pytest.mark.parametrize("case", PATCH_CASES, ids=lambda c: c["id"])
def test_caller_asserted_source_fields(tmp_path: Path, case: dict, capsys):
    repo_dir, commits = _make_git_repo(tmp_path)
    advisory = {
        "schema": "vata-advisory-fix-v1", "advisory_id": "ADV-2026-0001", "ecosystem": "npm",
        "package": "demo-mcp", "expected_repo": REPO_URL, "fix_commit": commits["fix"],
        "fix_files": [{"source_path": "src/server.js", "fixed_sha256": _sha256(FIXED_CODE), "vulnerable_sha256": _sha256(VULN_CODE)}],
    }
    if case["scenario"] == "missing_repo_url":
        tgz = _make_npm_tgz(tmp_path / "demo.tgz", {"package.json": PKG_JSON, "src/server.js": FIXED_CODE})
        source = {"repo_path": str(repo_dir), "candidate_commit": commits["fix"]}
    else:
        tgz = _make_npm_tgz(tmp_path / "demo.tgz", {"package.json": PKG_JSON, "src/server.js": VULN_CODE, "src/other.js": b"OTHER=1\n"})
        source = {"repo_url": REPO_URL, "repo_path": str(repo_dir), "candidate_commit": commits["fix"],
                  "ignore_artifact_paths": ["src/server.js"]}
    evidence = {
        "schema": "vata-patched-evidence-v1",
        "artifact": {"ecosystem": "npm", "registry": REGISTRY, "package": "demo-mcp", "version": "1.2.4",
                     "registry_sha256": hashlib.sha256(tgz.read_bytes()).hexdigest()},
        "retained_archive": str(tgz),
        "source": source,
    }
    ev_p, adv_p = tmp_path / "ev.json", tmp_path / "adv.json"
    ev_p.write_text(json.dumps(evidence)); adv_p.write_text(json.dumps(advisory))
    res = evaluate_patched_claim(ev_p, adv_p, expected_registry=REGISTRY, expected_repo=REPO_URL, min_evidence=case["min_evidence"])
    assert res["patched_verdict"] == case["expected_verdict"]
    assert res["pr12_verdict"] == case["expected_pr12"]
    if case["scenario"] == "missing_repo_url":
        assert "SOURCE_REPO_MISSING" in res["c2"]["reasons"]
    capsys.readouterr()
    rc = main(["check-patched", str(ev_p), "--expected-registry", REGISTRY, "--expected-repo", REPO_URL,
               "--advisory", str(adv_p), "--min-evidence", case["min_evidence"]])
    assert rc == case["expected_exit"]
