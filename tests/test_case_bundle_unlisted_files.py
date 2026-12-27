"""Regression tests: case-bundle verification rejects files not listed in SHA256SUMS.txt.

Synthetic, benign fixtures only. Keys are generated per test.
"""
from __future__ import annotations

import os
from pathlib import Path

from vata_sentinel.cli import EXIT_OK, EXIT_VERIFICATION_FAILED
from vata_sentinel.cli import main as cli_main
from vata_sentinel.llm import DeterministicDemoProvider
from vata_sentinel.models import InvestigationClaim
from vata_sentinel.orchestrator import InvestigationBrief, InvestigationOrchestrator
from vata_sentinel.reporting import load_public_keys, verify_case_bundle, write_case_bundle
from vata_sentinel.security import TargetAuthorizationPolicy

from test_platform_d1_integration import _write_key_files


def _bundle(tmp_path: Path) -> tuple[Path, Path]:
    op_priv, op_pub, _ = _write_key_files(tmp_path)
    policy = TargetAuthorizationPolicy(allowed_artifact_roots=(str(tmp_path),))
    orch = InvestigationOrchestrator(llm_provider=DeterministicDemoProvider(), policy=policy)
    res = orch.run(
        InvestigationBrief(
            incident_id="INC-UNLISTED",
            summary="Unlisted-file regression test (synthetic).",
            claims=[InvestigationClaim("C1", "Generic claim.", "generic")],
        ),
        private_key_b64=op_priv.read_text(encoding="utf-8").strip(),
        key_id="test-op",
    )
    case_dir = tmp_path / "bundle"
    write_case_bundle(res.report, case_dir)
    return case_dir, op_pub


def test_legitimate_bundle_still_verifies(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    assert sorted(p.name for p in case_dir.iterdir()) == [
        "SHA256SUMS.txt", "investigation_summary.md", "signed_investigation_report.json",
    ]
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is True
    assert vres["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"
    assert cli_main(["verify", "--case-dir", str(case_dir), "--pub", str(op_pub)]) == EXIT_OK


def test_unlisted_extra_file_rejected(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    (case_dir / "notes.txt").write_text("synthetic unlisted file\n", encoding="utf-8")
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is False
    assert any("Unlisted file" in e and "notes.txt" in e for e in vres["errors"])
    assert cli_main(["verify", "--case-dir", str(case_dir), "--pub", str(op_pub)]) == EXIT_VERIFICATION_FAILED


def test_unlisted_hidden_file_rejected(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    (case_dir / ".extra").write_text("synthetic hidden file\n", encoding="utf-8")
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is False
    assert any(".extra" in e for e in vres["errors"])


def test_unlisted_file_in_subdirectory_rejected(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    (case_dir / "attachments").mkdir()
    (case_dir / "attachments" / "extra.json").write_text("{}\n", encoding="utf-8")
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is False
    assert any("attachments/extra.json" in e for e in vres["errors"])


def test_unlisted_symlink_rejected(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("synthetic\n", encoding="utf-8")
    os.symlink(outside, case_dir / "link.txt")
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is False
    assert any("link.txt" in e for e in vres["errors"])


def test_listed_file_in_subdirectory_still_verifies(tmp_path: Path) -> None:
    """A manifest may legitimately list a file in a subdirectory; that file is not 'unlisted'."""
    import hashlib
    case_dir, op_pub = _bundle(tmp_path)
    (case_dir / "attachments").mkdir()
    extra = case_dir / "attachments" / "listed.txt"
    extra.write_text("synthetic listed attachment\n", encoding="utf-8")
    digest = hashlib.sha256(extra.read_bytes()).hexdigest()
    sums = case_dir / "SHA256SUMS.txt"
    sums.write_text(sums.read_text(encoding="utf-8") + f"{digest}  attachments/listed.txt\n", encoding="utf-8")
    vres = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert vres["valid"] is True, vres["errors"]
