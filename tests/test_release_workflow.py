from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REUSABLE = ROOT / ".github" / "workflows" / "release.yml"
CALLER_070 = ROOT / ".github" / "workflows" / "release-v0.7.0.yml"
LEGACY_060 = ROOT / ".github" / "workflows" / "release-v0.6.0.yml"


def _publish_block(text: str) -> str:
    return text.split("\n  publish-github:\n", 1)[1]


def test_reusable_release_workflow_blocks_publish_on_tests_and_floor_gate():
    wf = REUSABLE.read_text(encoding="utf-8")
    assert "workflow_call:" in wf
    assert "pytest -v -rs" in wf
    assert "uses: ./.github/workflows/release-floor-gate.yml" in wf
    assert "needs: [verify-and-build, mcp-siu-floor-gate]" in _publish_block(wf)
    assert 'm.version("vata-sentinel") == v' in wf
    assert "twine upload" not in wf
    assert "pypa/gh-action-pypi-publish" not in wf


def test_reusable_release_workflow_refuses_existing_tag_or_release():
    publish = _publish_block(REUSABLE.read_text(encoding="utf-8"))
    assert 'gh release view "$tag"' in publish
    assert 'git/ref/tags/$tag' in publish
    assert publish.count("exit 1") >= 2


def test_v070_release_caller_uses_reusable_workflow_on_release_branch_push():
    caller = CALLER_070.read_text(encoding="utf-8")
    assert "branches: [release/v0.7.0]" in caller
    assert "uses: ./.github/workflows/release.yml" in caller
    assert 'version: "0.7.0"' in caller
    assert "pull_request" not in caller


def test_v070_caller_cannot_publish_without_reusable_gates():
    caller = CALLER_070.read_text(encoding="utf-8")
    assert "gh release create" not in caller
    assert "contents: write" in caller


def test_legacy_v060_release_workflow_still_blocks_on_floor_gate():
    legacy = LEGACY_060.read_text(encoding="utf-8")
    assert "needs: [verify-and-build, mcp-siu-floor-gate]" in legacy
