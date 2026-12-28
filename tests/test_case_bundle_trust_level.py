"""Regression tests: an invalid case bundle never reports top-level CRYPTOGRAPHICALLY_VERIFIED."""
from __future__ import annotations

from pathlib import Path

from vata_sentinel.reporting import load_public_keys, verify_case_bundle

from test_case_bundle_unlisted_files import _bundle


def test_valid_bundle_top_level_verified(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    v = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert v["valid"] is True
    assert v["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"


def test_tampered_summary_top_level_not_verified(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    with (case_dir / "investigation_summary.md").open("a", encoding="utf-8") as f:
        f.write(" ")
    v = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert v["valid"] is False
    assert v["trust_level"] == "VERIFICATION_FAILED"
    # Inner report detail is preserved.
    assert v["report_verification"]["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"


def test_unlisted_file_top_level_not_verified(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    (case_dir / "notes.txt").write_text("synthetic\n", encoding="utf-8")
    v = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert v["valid"] is False
    assert v["trust_level"] == "VERIFICATION_FAILED"
    assert v["report_verification"]["trust_level"] == "CRYPTOGRAPHICALLY_VERIFIED"


def test_missing_manifest_top_level_not_verified(tmp_path: Path) -> None:
    case_dir, op_pub = _bundle(tmp_path)
    (case_dir / "SHA256SUMS.txt").unlink()
    v = verify_case_bundle(case_dir, load_public_keys(op_pub))
    assert v["valid"] is False
    assert v["trust_level"] == "VERIFICATION_FAILED"
