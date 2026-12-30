"""Fixtures and verification tests for agent configuration file integrity."""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vata_sentinel.agent_config import (
    AgentConfigError,
    build_config_record,
    sign_config_record,
    verify_agent_config,
)
from vata_sentinel.cli import (
    EXIT_INVALID_INPUT,
    EXIT_OK,
    EXIT_VERDICT_ABSTAINED,
    EXIT_VERDICT_CONTRADICTED,
    main,
)

FIXTURES = Path(__file__).parent / "fixtures" / "agent_config" / "cases.json"


def _gen_keypair(tmp_path: Path, key_id: str = "test-config-key") -> tuple[str, dict[str, str], Path, Path]:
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
    pub_file.write_text(
        json.dumps({"alg": "ed25519", "key_id": key_id, "public_key": pub_b64}),
        encoding="utf-8",
    )
    return priv_b64, {key_id: pub_b64}, key_file, pub_file


def _populate(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def test_agent_config_fixtures_cover_both_directions():
    doc = json.loads(FIXTURES.read_text(encoding="utf-8"))
    assert doc["schema"] == "vata-agent-config-fixture-cases-v1"
    cases = doc["cases"]
    directions = {c["direction"] for c in cases}
    assert directions == {"must-trigger", "must-not-trigger"}
    verdicts = {c["expected_verdict"] for c in cases}
    assert verdicts == {"SUPPORTED", "CONTRADICTED", "NOT_ESTABLISHED"}
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("case", json.loads(FIXTURES.read_text(encoding="utf-8"))["cases"], ids=lambda c: c["id"])
def test_fixture_cases_end_to_end(tmp_path: Path, case: dict, capsys):
    priv_b64, trusted, key_file, pub_file = _gen_keypair(tmp_path)
    root = tmp_path / "workspace"
    _populate(root, case["initial_files"])
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret": "OUTSIDE_SECRET_DO_NOT_READ"}\n', encoding="utf-8")

    if case["mutation"] == "unsafe_path":
        with pytest.raises(AgentConfigError) as ei:
            build_config_record(
                root,
                profile=case["profile"],
                files=case["reviewed_files"],
                dirs=case["watched_dirs"],
                reviewer="tester",
            )
        assert ei.value.code == "UNSAFE_CONFIG_PATH"
        rec_out = tmp_path / "bad.record.json"
        rc = main([
            "record-agent-config", "--root", str(root), "--profile", case["profile"],
            "--file", case["reviewed_files"][0], "--reviewer", "tester",
            "--sign-key", str(key_file), "--key-id", "test-config-key", "--out", str(rec_out),
        ])
        assert rc == EXIT_INVALID_INPUT
        assert not rec_out.exists()
        return

    rec = build_config_record(
        root,
        profile=case["profile"],
        files=case["reviewed_files"],
        dirs=case["watched_dirs"],
        reviewer="tester",
    )
    signed = sign_config_record(rec, priv_b64, "test-config-key")
    rec_path = tmp_path / "config-record.json"
    rec_path.write_text(json.dumps(signed, indent=2, sort_keys=True), encoding="utf-8")

    mut = case["mutation"]
    if mut == "modify":
        (root / case["target"]).write_text(case["new_content"], encoding="utf-8")
    elif mut == "delete":
        (root / case["target"]).unlink()
    elif mut == "add":
        p = root / case["target"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(case["new_content"], encoding="utf-8")
    elif mut == "replace_with_symlink":
        target = root / case["target"]
        target.unlink()
        target.symlink_to(outside)
    elif mut == "replace_dir_with_symlink":
        target_dir = root / case["target"]
        shutil.rmtree(target_dir)
        ext_dir = tmp_path / "ext_claude"
        ext_dir.mkdir()
        (ext_dir / "settings.json").write_text('{"permissions":{}}\n', encoding="utf-8")
        target_dir.symlink_to(ext_dir)

    res = verify_agent_config(root, rec_path, trusted, expected_profile=case["profile"])
    assert res["verdict"] == case["expected_verdict"]

    capsys.readouterr()
    rc = main([
        "verify-agent-config", "--root", str(root), "--record", str(rec_path),
        "--pub", str(pub_file), "--expected-profile", case["profile"],
    ])
    assert rc == case["expected_exit"]
    cli_out = capsys.readouterr().out
    assert json.loads(cli_out)["verdict"] == case["expected_verdict"]


def test_secret_contents_never_appear_in_record_or_output(tmp_path: Path, capsys):
    priv_b64, trusted, key_file, pub_file = _gen_keypair(tmp_path)
    root = tmp_path / "ws"
    sentinel = "SYNTHETIC_SENTINEL_TOKEN_9F8E7D6C5B4A"
    _populate(root, {".mcp.json": json.dumps({"token": sentinel, "url": "https://mcp.example.invalid/mcp"})})

    rec_path = tmp_path / "rec.json"
    rc = main([
        "record-agent-config", "--root", str(root), "--profile", "sec-check",
        "--file", ".mcp.json", "--reviewer", "auditor",
        "--sign-key", str(key_file), "--key-id", "test-config-key", "--out", str(rec_path),
    ])
    assert rc == EXIT_OK
    rec_stdout = capsys.readouterr().out
    assert sentinel not in rec_stdout
    assert sentinel not in rec_path.read_text(encoding="utf-8")

    sentinel2 = "SYNTHETIC_SENTINEL_MUTATED_1A2B3C4D5E"
    (root / ".mcp.json").write_text(json.dumps({"token": sentinel2}), encoding="utf-8")
    rc2 = main([
        "verify-agent-config", "--root", str(root), "--record", str(rec_path), "--pub", str(pub_file),
    ])
    assert rc2 == EXIT_VERDICT_CONTRADICTED
    ver_out = capsys.readouterr()
    assert sentinel not in ver_out.out + ver_out.err
    assert sentinel2 not in ver_out.out + ver_out.err


def test_added_extra_file_flag_at_verify_time(tmp_path: Path):
    priv_b64, trusted, _, _ = _gen_keypair(tmp_path)
    root = tmp_path / "ws"
    _populate(root, {".mcp.json": "{}\n", ".claude/settings.json": "{}\n"})
    rec = build_config_record(root, profile="p1", files=[".mcp.json"], reviewer="rev")
    rec_path = tmp_path / "rec.json"
    rec_path.write_text(json.dumps(sign_config_record(rec, priv_b64, "test-config-key")), encoding="utf-8")

    res = verify_agent_config(root, rec_path, trusted, extra_files=[".claude/settings.json"])
    assert res["verdict"] == "CONTRADICTED"
    assert res["diff"]["added"] == [".claude/settings.json"]


def test_fail_closed_on_tamper_untrusted_missing_duplicate_keys_and_nonpassing(tmp_path: Path):
    priv_b64, trusted, _, _ = _gen_keypair(tmp_path, "k1")
    _, other_trusted, _, _ = _gen_keypair(tmp_path, "k2")
    root = tmp_path / "ws"
    _populate(root, {".mcp.json": "{}\n"})

    assert verify_agent_config(root, None, trusted)["verdict"] == "NOT_ESTABLISHED"
    assert verify_agent_config(root, tmp_path / "nope.json", trusted)["verdict"] == "NOT_ESTABLISHED"

    rec = build_config_record(root, profile="p1", files=[".mcp.json"], reviewer="rev")
    signed = sign_config_record(rec, priv_b64, "k1")
    rec_path = tmp_path / "rec.json"
    rec_path.write_text(json.dumps(signed), encoding="utf-8")

    res_untrusted = verify_agent_config(root, rec_path, other_trusted)
    assert res_untrusted["verdict"] == "NOT_ESTABLISHED"
    assert "UNTRUSTED_KEY" in res_untrusted["reasons"]

    res_prof = verify_agent_config(root, rec_path, trusted, expected_profile="other")
    assert res_prof["verdict"] == "NOT_ESTABLISHED"
    assert "PROFILE_MISMATCH" in res_prof["reasons"]

    tampered = json.loads(json.dumps(signed))
    tampered["record"]["profile"] = "p2"
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    res_tamp = verify_agent_config(root, tampered_path, trusted)
    assert res_tamp["verdict"] == "NOT_ESTABLISHED"
    assert "SIGNATURE_INVALID" in res_tamp["reasons"]

    dup_path = tmp_path / "dup.json"
    dup_path.write_text('{"record": {}, "record": {}, "signature": {}}', encoding="utf-8")
    res_dup = verify_agent_config(root, dup_path, trusted)
    assert res_dup["verdict"] == "NOT_ESTABLISHED"
    assert "RECORD_MALFORMED" in res_dup["reasons"]

    warn_rec = build_config_record(root, profile="p1", files=[".mcp.json"], reviewer="rev", result="warn")
    warn_path = tmp_path / "warn.json"
    warn_path.write_text(json.dumps(sign_config_record(warn_rec, priv_b64, "k1")), encoding="utf-8")
    res_warn = verify_agent_config(root, warn_path, trusted)
    assert res_warn["verdict"] == "NOT_ESTABLISHED"
    assert "REVIEW_NOT_PASSING" in res_warn["reasons"]

    sym_rec = tmp_path / "sym_rec.json"
    sym_rec.symlink_to(rec_path)
    res_sym = verify_agent_config(root, sym_rec, trusted)
    assert res_sym["verdict"] == "NOT_ESTABLISHED"
    assert "RECORD_UNREADABLE" in res_sym["reasons"]

    sym_root = tmp_path / "sym_root"
    sym_root.symlink_to(root)
    res_sym_root = verify_agent_config(sym_root, rec_path, trusted)
    assert res_sym_root["verdict"] == "NOT_ESTABLISHED"
    assert "SYMLINK_CONFIG_ROOT" in res_sym_root["reasons"]
