"""Fixtures and verification tests for patched-claim verification (SPEC.md)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vata_sentinel.artifact_verdict import sign_artifact_verdict, verify_artifact_verdict
from vata_sentinel.cli import (
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_VERDICT_ABSTAINED,
    EXIT_VERDICT_CONTRADICTED,
    main,
)
from vata_sentinel.patched_verification import (
    evaluate_patched_claim,
    sign_patched_verdict,
    verify_patched_verdict,
)

FIXTURES = Path(__file__).parent / "fixtures" / "patched_verification" / "cases.json"
REGISTRY = "https://registry.example.invalid/npm"
REPO_URL = "https://git.example.invalid/example-org/demo-mcp"
FORK_URL = "https://git.example.invalid/fork-org/demo-mcp"

VULN_CODE = b'export const HOST = "0.0.0.0";\n'
FIXED_CODE = b'export const HOST = "127.0.0.1";\n'
PKG_JSON = b'{"name":"demo-mcp","version":"1.2.4"}\n'


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sri_sha512(path: Path) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(path.read_bytes()).digest()).decode("ascii")


def _gen_keypair(tmp_path: Path, key_id: str = "test-patch-key") -> tuple[str, dict[str, str], Path, Path]:
    sk = Ed25519PrivateKey.generate()
    priv_b64 = base64.urlsafe_b64encode(
        sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    ).rstrip(b"=").decode("ascii")
    pub_b64 = base64.urlsafe_b64encode(
        sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).rstrip(b"=").decode("ascii")
    key_file = tmp_path / f"{key_id}.key"
    pub_file = tmp_path / f"{key_id}.pub.json"
    key_file.write_text(priv_b64 + "\n", encoding="utf-8")
    pub_file.write_text(json.dumps({"alg": "ed25519", "key_id": key_id, "public_key": pub_b64}), encoding="utf-8")
    return priv_b64, {key_id: pub_b64}, key_file, pub_file


def _git(repo: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "PATH": "/usr/bin:/bin",
    }
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, check=True)
    return p.stdout.strip()


def _make_git_repo(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    repo = tmp_path / "demo-repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "package.json").write_bytes(PKG_JSON)
    (repo / "src").mkdir()
    (repo / "src" / "server.js").write_bytes(VULN_CODE)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial vulnerable")
    c_vuln = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "backport")
    (repo / "src" / "server.js").write_bytes(FIXED_CODE)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "backport fix")
    c_backport = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "main")
    (repo / "src" / "server.js").write_bytes(FIXED_CODE)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix bind host")
    c_fix = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "reverted")
    (repo / "src" / "server.js").write_bytes(VULN_CODE)
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "revert fix")
    c_reverted = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "main")
    return repo, {"vuln": c_vuln, "fix": c_fix, "reverted": c_reverted, "backport": c_backport}


def _make_npm_tgz(dest: Path, files: dict[str, bytes]) -> Path:
    with tarfile.open(dest, "w:gz") as tf:
        for rel, content in sorted(files.items()):
            info = tarfile.TarInfo(name=f"package/{rel}")
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
    return dest


def _make_wheel(dest: Path, files: dict[str, bytes]) -> Path:
    rec_lines = []
    with zipfile.ZipFile(dest, "w") as zf:
        for rel, content in sorted(files.items()):
            zf.writestr(rel, content)
            b64 = base64.urlsafe_b64encode(hashlib.sha256(content).digest()).rstrip(b"=").decode("ascii")
            rec_lines.append(f"{rel},sha256={b64},{len(content)}")
        rec_path = "demo_pkg-1.2.4.dist-info/RECORD"
        rec_lines.append(f"{rec_path},,")
        zf.writestr(rec_path, ("\n".join(rec_lines) + "\n").encode("utf-8"))
    return dest


def test_patched_verification_fixtures_cover_both_directions():
    doc = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert doc["schema"] == "vata-patched-verification-fixture-cases-v1"
    cases = doc["cases"]
    assert {c["direction"] for c in cases} == {"must-trigger", "must-not-trigger"}
    assert {c["expected_verdict"] for c in cases} == {
        "PATCHED_SUPPORTED",
        "PATCHED_CONTRADICTED",
        "UNKNOWN",
    }
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("case", json.loads(FIXTURES.read_text(encoding="utf-8"))["cases"], ids=lambda c: c["id"])
def test_spec_fixture_matrix(tmp_path: Path, case: dict, capsys):
    repo_dir, commits = _make_git_repo(tmp_path)
    advisory = {
        "schema": "vata-advisory-fix-v1",
        "advisory_id": "ADV-2026-0001",
        "ecosystem": "npm",
        "package": "demo-mcp",
        "expected_repo": REPO_URL,
        "fix_commit": commits["fix"],
        "fix_files": [
            {
                "source_path": "src/server.js",
                "fixed_sha256": _sha256(FIXED_CODE),
                "vulnerable_sha256": _sha256(VULN_CODE),
            }
        ],
    }
    scenario = case["scenario"]
    tgz = _make_npm_tgz(tmp_path / "demo-1.2.4.tgz", {"package.json": PKG_JSON, "src/server.js": FIXED_CODE})
    evidence: dict = {
        "schema": "vata-patched-evidence-v1",
        "artifact": {
            "ecosystem": "npm",
            "registry": REGISTRY,
            "package": "demo-mcp",
            "version": "1.2.4",
            "registry_sha256": hashlib.sha256(tgz.read_bytes()).hexdigest(),
            "registry_integrity": _sri_sha512(tgz),
        },
        "retained_archive": str(tgz),
        "source": {
            "repo_url": REPO_URL,
            "repo_path": str(repo_dir),
            "candidate_commit": commits["fix"],
        },
    }

    if scenario == "digest_mismatch":
        evidence["artifact"]["registry_sha256"] = "0" * 64
    elif scenario == "repo_mismatch":
        evidence["source"]["repo_url"] = FORK_URL
    elif scenario == "e3_only":
        evidence["source"]["compare_files"] = False
        evidence["weak_claims"] = {"gitHead": commits["fix"]}
    elif scenario == "e1_requested":
        evidence["provenance"] = {"kind": "npm-slsa-v1", "note": "synthetic unverified bundle"}
    elif scenario in ("wheel_installed_match", "wheel_installed_tampered"):
        advisory["ecosystem"] = "pypi"
        whl = _make_wheel(tmp_path / "demo_pkg-1.2.4-py3-none-any.whl", {"package.json": PKG_JSON, "src/server.js": FIXED_CODE})
        inst = tmp_path / "site-packages"
        inst.mkdir()
        with zipfile.ZipFile(whl, "r") as zf:
            zf.extractall(inst)
        if scenario == "wheel_installed_tampered":
            (inst / "src" / "server.js").write_bytes(VULN_CODE)
            b64_v = base64.urlsafe_b64encode(hashlib.sha256(VULN_CODE).digest()).rstrip(b"=").decode("ascii")
            rec_file = inst / "demo_pkg-1.2.4.dist-info" / "RECORD"
            rec_file.write_text(f"src/server.js,sha256={b64_v},{len(VULN_CODE)}\n", encoding="utf-8")
        evidence["artifact"]["ecosystem"] = "pypi"
        evidence["artifact"]["registry_sha256"] = hashlib.sha256(whl.read_bytes()).hexdigest()
        evidence["artifact"].pop("registry_integrity")
        evidence["retained_archive"] = str(whl)
        evidence["installed_dir"] = str(inst)
    elif scenario == "fix_reverted":
        rev_tgz = _make_npm_tgz(tmp_path / "rev.tgz", {"package.json": PKG_JSON, "src/server.js": VULN_CODE})
        evidence["retained_archive"] = str(rev_tgz)
        evidence["artifact"]["registry_sha256"] = hashlib.sha256(rev_tgz.read_bytes()).hexdigest()
        evidence["artifact"]["registry_integrity"] = _sri_sha512(rev_tgz)
        evidence["source"]["candidate_commit"] = commits["reverted"]
    elif scenario == "backport_not_ancestor":
        evidence["source"]["candidate_commit"] = commits["backport"]
    elif scenario == "artifact_ships_vulnerable":
        vuln_tgz = _make_npm_tgz(tmp_path / "vuln.tgz", {"package.json": PKG_JSON, "src/server.js": VULN_CODE})
        evidence["retained_archive"] = str(vuln_tgz)
        evidence["artifact"]["registry_sha256"] = hashlib.sha256(vuln_tgz.read_bytes()).hexdigest()
        evidence["artifact"]["registry_integrity"] = _sri_sha512(vuln_tgz)

    ev_path = tmp_path / "evidence.json"
    adv_path = tmp_path / "advisory.json"
    ev_path.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    adv_path.write_text(json.dumps(advisory, indent=2), encoding="utf-8")

    res = evaluate_patched_claim(
        ev_path,
        adv_path,
        expected_registry=REGISTRY,
        expected_repo=REPO_URL,
        min_evidence=case["min_evidence"],
    )
    assert res["patched_verdict"] == case["expected_verdict"]
    assert res["pr12_verdict"] == case["expected_pr12"]
    if scenario == "e1_requested":
        assert "E1_VERIFICATION_NOT_IMPLEMENTED" in res["c2"]["reasons"]

    capsys.readouterr()
    rc = main([
        "check-patched", str(ev_path),
        "--expected-registry", REGISTRY,
        "--expected-repo", REPO_URL,
        "--advisory", str(adv_path),
        "--min-evidence", case["min_evidence"],
    ])
    assert rc == case["expected_exit"]
    assert json.loads(capsys.readouterr().out)["patched_verdict"] == case["expected_verdict"]


def test_signed_patched_verdict_and_pr12_isolation_f14_f15_f16(tmp_path: Path, capsys):
    priv_b64, trusted, key_file, pub_file = _gen_keypair(tmp_path)
    repo_dir, commits = _make_git_repo(tmp_path)
    tgz = _make_npm_tgz(tmp_path / "demo-1.2.4.tgz", {"package.json": PKG_JSON, "src/server.js": FIXED_CODE})
    assessment = tmp_path / "assessment.txt"
    assessment.write_text("reviewed\n", encoding="utf-8")

    v1_rec = sign_artifact_verdict(
        tgz, assessment, source_registry=REGISTRY, claim="adv-review",
        verdict="SUPPORTED", valid_until="2099-01-01T00:00:00Z",
        private_key_b64=priv_b64, key_id="test-patch-key",
    )
    v1_check = verify_artifact_verdict(
        v1_rec, tgz, assessment, expected_registry=REGISTRY, expected_claim="adv-review",
        trusted_public_keys=trusted,
    )
    assert v1_check["binding_verdict"] == "SUPPORTED"
    assert v1_check["attested_verdict"] == "SUPPORTED"

    advisory = {
        "schema": "vata-advisory-fix-v1",
        "advisory_id": "ADV-2026-0001",
        "ecosystem": "npm",
        "package": "demo-mcp",
        "expected_repo": REPO_URL,
        "fix_commit": commits["fix"],
        "fix_files": [{"source_path": "src/server.js", "fixed_sha256": _sha256(FIXED_CODE)}],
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
        "source": {"repo_url": REPO_URL, "repo_path": str(repo_dir), "candidate_commit": commits["fix"]},
    }
    ev_path = tmp_path / "ev.json"
    adv_path = tmp_path / "adv.json"
    ev_path.write_text(json.dumps(evidence), encoding="utf-8")
    adv_path.write_text(json.dumps(advisory), encoding="utf-8")

    signed_path = tmp_path / "patched-verdict.json"
    rc = main([
        "sign-patched-verdict", str(ev_path),
        "--expected-registry", REGISTRY, "--expected-repo", REPO_URL,
        "--advisory", str(adv_path), "--claim", "cve-check",
        "--valid-until", "2099-01-01T00:00:00Z",
        "--artifact-verdict-sha256", v1_rec["report_sha256"],
        "--sign-key", str(key_file), "--key-id", "test-patch-key",
        "--out", str(signed_path),
    ])
    assert rc == EXIT_OK
    signed_doc = json.loads(signed_path.read_text(encoding="utf-8"))
    assert signed_doc["artifact_verdict_sha256"] == v1_rec["report_sha256"]

    capsys.readouterr()
    rc_v = main([
        "verify-patched-verdict", str(signed_path),
        "--expected-registry", REGISTRY, "--expected-repo", REPO_URL,
        "--expected-claim", "cve-check", "--expected-advisory", "ADV-2026-0001",
        "--pub", str(pub_file), "--artifact", str(tgz),
    ])
    assert rc_v == EXIT_OK
    assert json.loads(capsys.readouterr().out)["patched_verdict"] == "PATCHED_SUPPORTED"

    v1_on_patched = verify_artifact_verdict(
        signed_doc, tgz, assessment, expected_registry=REGISTRY, expected_claim="cve-check",
        trusted_public_keys=trusted,
    )
    assert v1_on_patched["binding_verdict"] == "NOT_ESTABLISHED"

    dup_ev = tmp_path / "dup.json"
    dup_ev.write_text('{"schema": "vata-patched-evidence-v1", "schema": "vata-patched-evidence-v1"}', encoding="utf-8")
    rc_dup = main([
        "check-patched", str(dup_ev),
        "--expected-registry", REGISTRY, "--expected-repo", REPO_URL, "--advisory", str(adv_path),
    ])
    assert rc_dup == EXIT_INVALID_INPUT
