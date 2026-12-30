"""Fixtures and tests for combined MCP deployment evidence packs."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vata_sentinel.artifact_verdict import sign_artifact_verdict
from vata_sentinel.cli import (
    EXIT_OK,
    EXIT_VERDICT_ABSTAINED,
    EXIT_VERDICT_CONTRADICTED,
    main,
)
from vata_sentinel.deployment_evidence import combine_deployment_evidence, verify_deployment_evidence
from vata_sentinel.patched_verification import evaluate_patched_claim, sign_patched_verdict

FIXTURES = Path(__file__).parent / "fixtures" / "deployment_evidence" / "cases.json"
REGISTRY = "https://registry.example.invalid/npm"
REPO_URL = "https://git.example.invalid/example-org/demo-mcp"
VULN_CODE = b'export const HOST = "0.0.0.0";\n'
FIXED_CODE = b'export const HOST = "127.0.0.1";\n'


def _gen_keypair(tmp_path: Path, key_id: str = "deploy-key") -> tuple[str, dict[str, str], Path, Path]:
    sk = Ed25519PrivateKey.generate()
    priv_b64 = base64.urlsafe_b64encode(
        sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).rstrip(b"=").decode("ascii")
    pub_b64 = base64.urlsafe_b64encode(
        sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).rstrip(b"=").decode("ascii")
    kf = tmp_path / f"{key_id}.key"
    pf = tmp_path / f"{key_id}.pub.json"
    kf.write_text(priv_b64 + "\n", encoding="utf-8")
    pf.write_text(json.dumps({"alg": "ed25519", "key_id": key_id, "public_key": pub_b64}), encoding="utf-8")
    return priv_b64, {key_id: pub_b64}, kf, pf


def _make_authscan_report(path: Path, scenario: str) -> Path:
    base: dict = {
        "schema_version": 3,
        "target": "https://mcp.example.invalid/mcp",
        "scan_mode": "live",
        "exit_code": 0,
        "findings": [],
        "probes": [
            {"probe_id": 14, "name": "rate limiting", "status": "EXCLUDED", "limitation": "no request budget"}
        ],
        "not_tested": ["tool-call-execution"],
    }
    if scenario == "zero_auth":
        base["exit_code"] = 1
        base["findings"] = [{"rule": "ZERO-AUTH", "severity": "HIGH", "title": "Unauthenticated MCP endpoint"}]
    elif scenario == "credential_required":
        base["exit_code"] = 5
        base["probes"].append({
            "probe_id": 13,
            "name": "cross-origin read",
            "status": "EXCLUDED",
            "limitation": "credential-free response needed; HTTP 401 requires one",
        })
    elif scenario == "inconclusive":
        base["exit_code"] = 3
    path.write_text(json.dumps(base, indent=2), encoding="utf-8")
    return path


def _make_repo_and_tgz(tmp_path: Path, ship_code: bytes) -> tuple[Path, str, Path]:
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {
        "GIT_AUTHOR_NAME": "T",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "T",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "PATH": "/usr/bin:/bin",
    }
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True, env=env)
    (repo / "server.js").write_bytes(FIXED_CODE)
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=env)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "fix"], check=True, capture_output=True, env=env)
    commit = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True, env=env).stdout.strip()
    tgz = tmp_path / "pkg-1.2.4.tgz"
    with tarfile.open(tgz, "w:gz") as tf:
        info = tarfile.TarInfo(name="package/server.js")
        info.size = len(ship_code)
        tf.addfile(info, io.BytesIO(ship_code))
    return repo, commit, tgz


def test_deployment_evidence_fixtures_cover_both_directions():
    doc = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert doc["schema"] == "vata-deployment-evidence-fixture-cases-v1"
    cases = doc["cases"]
    assert {c["direction"] for c in cases} == {"must-trigger", "must-not-trigger"}
    assert {c["expected_deployment_verdict"] for c in cases} == {
        "SUPPORTED",
        "CONTRADICTED",
        "NOT_ESTABLISHED",
    }


@pytest.mark.parametrize("case", json.loads(FIXTURES.read_text(encoding="utf-8"))["cases"], ids=lambda c: c["id"])
def test_deployment_evidence_matrix(tmp_path: Path, case: dict, capsys):
    priv_b64, trusted, kf, pf = _gen_keypair(tmp_path)
    auth_path = _make_authscan_report(tmp_path / "authscan.json", case["auth_scenario"])

    art_scen = case["artifact_scenario"]
    ship_code = VULN_CODE if art_scen == "patched_contradicted" else FIXED_CODE
    repo, commit, tgz = _make_repo_and_tgz(tmp_path, ship_code)

    pack_path = tmp_path / "deployment-pack.json"
    if art_scen == "pr12_supported":
        assess = tmp_path / "assess.txt"
        assess.write_text("ok\n", encoding="utf-8")
        v1 = sign_artifact_verdict(
            tgz, assess, source_registry=REGISTRY, claim="deploy-claim",
            verdict="SUPPORTED", valid_until="2099-01-01T00:00:00Z",
            private_key_b64=priv_b64, key_id="deploy-key",
        )
        v1_path = tmp_path / "v1.json"
        v1_path.write_text(json.dumps(v1), encoding="utf-8")
        rc = main([
            "combine-deployment-evidence", "--deployment", "prod-mcp-1",
            "--authscan-report", str(auth_path),
            "--artifact-verdict", str(v1_path),
            "--artifact", str(tgz), "--assessment", str(assess),
            "--pub", str(pf), "--expected-registry", REGISTRY,
            "--expected-claim", "deploy-claim",
            "--valid-until", "2099-01-01T00:00:00Z",
            "--sign-key", str(kf), "--key-id", "deploy-key",
            "--out", str(pack_path),
        ])
        assert rc == EXIT_OK
    else:
        advisory = {
            "schema": "vata-advisory-fix-v1",
            "advisory_id": "ADV-2026-9999",
            "ecosystem": "npm",
            "package": "demo-mcp",
            "expected_repo": REPO_URL,
            "fix_commit": commit,
            "fix_files": [{"source_path": "server.js", "fixed_sha256": hashlib.sha256(FIXED_CODE).hexdigest()}],
        }
        evidence = {
            "schema": "vata-patched-evidence-v1",
            "artifact": {
                "ecosystem": "npm",
                "registry": REGISTRY,
                "package": "demo-mcp",
                "version": "1.2.4",
                "registry_sha256": hashlib.sha256(tgz.read_bytes()).hexdigest(),
            },
            "retained_archive": str(tgz),
            "source": {
                "repo_url": REPO_URL,
                "repo_path": str(repo),
                "candidate_commit": commit,
                "compare_files": art_scen != "patched_unknown",
            },
        }
        ev_p = tmp_path / "ev.json"
        adv_p = tmp_path / "adv.json"
        ev_p.write_text(json.dumps(evidence), encoding="utf-8")
        adv_p.write_text(json.dumps(advisory), encoding="utf-8")
        check = evaluate_patched_claim(ev_p, adv_p, expected_registry=REGISTRY, expected_repo=REPO_URL)
        pv = sign_patched_verdict(
            check, claim="deploy-claim", valid_until="2099-01-01T00:00:00Z",
            private_key_b64=priv_b64, key_id="deploy-key",
        )
        pv_path = tmp_path / "pv.json"
        pv_path.write_text(json.dumps(pv), encoding="utf-8")
        rc = main([
            "combine-deployment-evidence", "--deployment", "prod-mcp-1",
            "--authscan-report", str(auth_path),
            "--patched-verdict", str(pv_path),
            "--artifact", str(tgz),
            "--pub", str(pf), "--expected-registry", REGISTRY,
            "--expected-repo", REPO_URL, "--expected-claim", "deploy-claim",
            "--expected-advisory", "ADV-2026-9999",
            "--valid-until", "2099-01-01T00:00:00Z",
            "--sign-key", str(kf), "--key-id", "deploy-key",
            "--out", str(pack_path),
        ])
        assert rc == EXIT_OK

    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    assert pack["authscan"]["auth_posture"] == case["expected_auth_posture"]
    assert pack["deployment_verdict"] == case["expected_deployment_verdict"]
    assert len(pack["not_checked"]) >= 3
    assert any("rate limiting" in x for x in pack["not_checked"])

    capsys.readouterr()
    rc_v = main([
        "verify-deployment-evidence", str(pack_path),
        "--pub", str(pf), "--expected-deployment", "prod-mcp-1",
    ])
    assert rc_v == case["expected_exit"]
    assert json.loads(capsys.readouterr().out)["deployment_verdict"] == case["expected_deployment_verdict"]

    # Tampering fails closed
    tampered = json.loads(json.dumps(pack))
    tampered["deployment_verdict"] = "SUPPORTED"
    tampered["deployment_id"] = "other"
    assert verify_deployment_evidence(tampered, trusted)["binding_verdict"] == "NOT_ESTABLISHED"
