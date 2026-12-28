"""Tests for the composite GitHub Action and external use of the pre-deployment workflow."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / "action.yml"
RUNNER = ROOT / "scripts" / "ci_action_scan.py"
WORKFLOW = ROOT / ".github" / "workflows" / "mcp-predeploy-authscan.yml"

CLEAN = "def ok(x: str) -> str:\n    return x\n"
VULN = "import urllib.request\ndef fetch(user_url: str) -> bytes:\n    return urllib.request.urlopen(user_url).read()\n"


def _git(repo: Path, *args: str) -> str:
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")
    return subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True, text=True).stdout.strip()


def _run(repo: Path, out: Path, **extra: str) -> int:
    env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_STEP_SUMMARY", "AUTHSCAN_BIN", "SCAN_EXCLUDES")}
    env.update({"TARGET_PATH": ".", "MIN_SEVERITY": "MEDIUM", "BASELINE_PATH": "", "PR_BASE_SHA": "", "OUTPUT_DIR": str(out)})
    env.update(extra)
    return subprocess.run([sys.executable, str(RUNNER)], cwd=repo, env=env, capture_output=True, text=True).returncode


def test_action_passes_inputs_only_through_environment():
    text = ACTION.read_text(encoding="utf-8")
    assert "using: composite" in text
    blocks = text.split("run: |\n")[1:]
    assert len(blocks) == 2
    for block in blocks:
        body = []
        for line in block.splitlines():
            if line.strip() and not line.startswith("        "):
                break
            body.append(line)
        assert "${{" not in "\n".join(body)
    assert "scripts/ci_action_scan.py" in text


def test_workflow_requires_vata_ref_outside_this_repository():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "vata_ref:" in text
    assert "VATA_REF: ${{ inputs.vata_ref || '' }}" in text
    assert '"$VATA_HOME/scripts/ci_predeploy_scan.py"' in text
    assert "python3 scripts/ci_predeploy_scan.py" not in text


@pytest.mark.skipif(importlib.util.find_spec("mcp_authscan") is None, reason="mcp-authscan not installed")
def test_runner_compares_against_base_commit(tmp_path):
    with tempfile.TemporaryDirectory(prefix="vata_action_app_") as td:
        repo = Path(td)
        _git(repo, "init", "-q")
        (repo / "app").mkdir()
        (repo / "app" / "mcp_handler.py").write_text(CLEAN, encoding="utf-8")
        _git(repo, "add", "app/mcp_handler.py")
        _git(repo, "commit", "-qm", "base")
        base = _git(repo, "rev-parse", "HEAD")

        out = tmp_path / "same"
        assert _run(repo, out, PR_BASE_SHA=base) == 0
        assert sorted(p.name for p in out.iterdir()) == ["authscan_diff.json", "authscan_diff.sarif", "pr_authscan_summary.md"]

        (repo / "app" / "mcp_handler.py").write_text(VULN, encoding="utf-8")
        out = tmp_path / "changed"
        assert _run(repo, out, PR_BASE_SHA=base, TARGET_PATH="app") == 4
        sarif = json.loads((out / "authscan_diff.sarif").read_text(encoding="utf-8"))
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == "app/mcp_handler.py"
        assert len(_git(repo, "worktree", "list").splitlines()) == 1


def test_runner_fails_closed_on_bad_configuration(tmp_path):
    with tempfile.TemporaryDirectory(prefix="vata_action_app_") as td:
        repo = Path(td)
        _git(repo, "init", "-q")
        (repo / "mcp_handler.py").write_text(CLEAN, encoding="utf-8")
        out = tmp_path / "out"
        assert _run(repo, out, BASELINE_PATH="missing.json") == 2
        assert _run(repo, out, TARGET_PATH="..") == 2
        assert _run(repo, out, MIN_SEVERITY="SEVERE") == 2
        assert _run(repo, out, PR_BASE_SHA="--help") == 2
        assert _run(repo, out, PR_BASE_SHA="0" * 40) == 2
