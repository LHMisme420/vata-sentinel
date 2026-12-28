"""Tests for the read-only skills.sh line-by-line diff. Offline and synthetic."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from test_skills_sh import FakeNet, KEY_ID
from vata_sentinel import skills_sh, skills_sh_diff
from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, EXIT_VERDICT_ABSTAINED, EXIT_VERDICT_CONTRADICTED
from vata_sentinel.cli import main as cli_main
from vata_sentinel.reporting.signing import generate_ed25519_keypair

FIX = json.loads((Path(__file__).parent / "fixtures" / "skills_sh_diff" / "cases.json").read_text(encoding="utf-8"))
SID = FIX["skill_id"]
EXIT = {"SUPPORTED": EXIT_OK, "CONTRADICTED": EXIT_VERDICT_CONTRADICTED, "NOT_ESTABLISHED": EXIT_VERDICT_ABSTAINED}


def _repo(files: dict[str, str]) -> dict[str, bytes]:
    return {f"{FIX['folder']}/{k}": v.encode() for k, v in files.items()}


def _dir(root: Path, files: dict[str, str]) -> Path:
    for k, v in files.items():
        p = root / k
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(v.encode())
    return root


@pytest.fixture
def env(tmp_path, monkeypatch):
    net = FakeNet()
    commit = net.push(_repo(FIX["reviewed"]))
    priv, pub = generate_ed25519_keypair()
    rec = skills_sh.build_record(net, SID, commit, "Test Auditor", "pass")
    record = tmp_path / "record.json"
    record.write_text(json.dumps(skills_sh.sign_record(rec, priv, KEY_ID)))
    pubf = tmp_path / "pub.json"
    pubf.write_text(json.dumps({KEY_ID: pub}))
    monkeypatch.setattr(skills_sh, "make_fetcher", lambda token=None, timeout=20.0: net)
    return {"net": net, "commit": commit, "record": record, "keys": {KEY_ID: pub}, "pubf": pubf, "tmp": tmp_path}


def _check(res, case):
    assert res["verdict"] == case["verdict"]
    assert res["pre_run_allowed"] is (case["verdict"] == "SUPPORTED")
    assert res["diff_complete"] is True
    got = {d["path"]: d for d in res["file_diffs"]}
    assert set(got) == set(case["expected"])
    for path, exp in case["expected"].items():
        d = got[path]
        assert d["status"] == exp["status"]
        body = d["unified_diff"][2:]
        assert [l[1:] for l in body if l.startswith("-")] == exp["removed"]
        assert [l[1:] for l in body if l.startswith("+")] == exp["added"]
        assert d["lines_removed"] == len(exp["removed"]) and d["lines_added"] == len(exp["added"])


@pytest.mark.parametrize("case", FIX["cases"], ids=lambda c: c["name"])
def test_remote_diff_matches_fixture(env, case, capsys):
    env["net"].push(_repo(case["current"]))
    rc = cli_main(["diff-skills-sh", SID, "--record", str(env["record"]), "--pub", str(env["pubf"])])
    assert rc == EXIT[case["verdict"]]
    _check(json.loads(capsys.readouterr().out), case)


@pytest.mark.parametrize("case", FIX["cases"], ids=lambda c: c["name"])
def test_offline_local_diff_matches_fixture(env, case):
    reviewed = _dir(env["tmp"] / "reviewed", FIX["reviewed"])
    current = _dir(env["tmp"] / "current", case["current"])
    res = skills_sh_diff.diff_skill(SID, env["record"], env["keys"], skill_dir=current, reviewed_dir=reviewed)
    _check(res, case)


def test_untrusted_or_missing_record_shows_no_diff(env):
    env["net"].push(_repo(FIX["cases"][1]["current"]))
    _, other = generate_ed25519_keypair()
    for record, keys in ((None, env["keys"]), (env["record"], {KEY_ID: other})):
        res = skills_sh_diff.diff_skill(SID, record, keys, fetch=env["net"])
        assert res["verdict"] == "NOT_ESTABLISHED"
        assert res["file_diffs"] == [] and res["diff_complete"] is False


def test_reviewed_dir_must_match_signed_hashes(env):
    case = FIX["cases"][1]
    fake = _dir(env["tmp"] / "fake", {**FIX["reviewed"], "scripts/toc.py": "pass\n"})
    current = _dir(env["tmp"] / "current", case["current"])
    res = skills_sh_diff.diff_skill(SID, env["record"], env["keys"], skill_dir=current, reviewed_dir=fake)
    assert res["verdict"] == "NOT_ESTABLISHED"
    assert res["reasons"] == ["REVIEWED_CONTENT_MISMATCH: scripts/toc.py"]
    assert res["file_diffs"] == []


def test_missing_reviewed_source_abstains(env):
    current = _dir(env["tmp"] / "current", FIX["cases"][1]["current"])
    res = skills_sh_diff.diff_skill(SID, env["record"], env["keys"], skill_dir=current)
    assert res["verdict"] == "NOT_ESTABLISHED" and res["reasons"] == ["NO_REVIEWED_SOURCE"]


def test_binary_change_is_reported_without_lines(env):
    files = _repo(FIX["reviewed"])
    files[f"{FIX['folder']}/notes.txt"] = b"\x00\x01"
    env["net"].push(files)
    res = skills_sh_diff.diff_skill(SID, env["record"], env["keys"], fetch=env["net"])
    assert res["verdict"] == "CONTRADICTED"
    assert res["file_diffs"][0]["omitted"] == "BINARY_OR_NON_UTF8"
    assert res["diff_complete"] is False


def test_output_limit_marks_truncation(env, monkeypatch):
    monkeypatch.setattr(skills_sh_diff, "MAX_DIFF_LINES", 3)
    env["net"].push(_repo(FIX["cases"][2]["current"]))
    res = skills_sh_diff.diff_skill(SID, env["record"], env["keys"], fetch=env["net"])
    assert res["file_diffs"][0]["truncated"] is True
    assert res["file_diffs"][1]["omitted"] == "DIFF_OUTPUT_LIMIT"
    assert res["diff_complete"] is False


def test_text_output_has_no_raw_control_characters(env, capsys):
    env["net"].push(_repo(FIX["cases"][3]["current"]))
    rc = cli_main(["diff-skills-sh", SID, "--record", str(env["record"]), "--pub", str(env["pubf"]), "--format", "text"])
    out = capsys.readouterr().out
    assert rc == EXIT_VERDICT_CONTRADICTED
    assert "\x1b" not in out and "\u202e" not in out
    assert "\\u001b" in out


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
def test_symlink_in_reviewed_dir_abstains(env):
    reviewed = _dir(env["tmp"] / "reviewed", FIX["reviewed"])
    target = env["tmp"] / "elsewhere.py"
    target.write_bytes(FIX["reviewed"]["scripts/toc.py"].encode())
    (reviewed / "scripts" / "toc.py").unlink()
    (reviewed / "scripts" / "toc.py").symlink_to(target)
    current = _dir(env["tmp"] / "current", FIX["cases"][1]["current"])
    res = skills_sh_diff.diff_skill(SID, env["record"], env["keys"], skill_dir=current, reviewed_dir=reviewed)
    assert res["verdict"] == "NOT_ESTABLISHED"


def test_invalid_context_is_input_error(env):
    rc = cli_main(["diff-skills-sh", SID, "--record", str(env["record"]), "--pub", str(env["pubf"]), "--context", "99"])
    assert rc == EXIT_INVALID_INPUT
