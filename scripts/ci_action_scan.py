#!/usr/bin/env python3
"""Run the VATA Sentinel static pre-deployment check for the composite GitHub Action.

Scans TARGET_PATH in the caller's checkout with scripts/ci_predeploy_scan.py,
compares it with BASELINE_PATH or with the PR base commit, and writes only the
explanation files and a SARIF file to OUTPUT_DIR. Raw scanner output stays in a
temporary directory that is removed afterwards.

Exit codes: 0 pass, 2 scan or configuration failure, 4 new blocking findings,
10 unusable explanation input.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
SCAN_GATE = ROOT / "scripts" / "ci_predeploy_scan.py"
SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _scan(target: Path, work: Path, name: str) -> Path | None:
    report = work / f"{name}.json"
    env = dict(os.environ)
    env.update({
        "SCAN_MODE": "static",
        "TARGET_PATH": str(target),
        "TARGET_URL": "",
        "ALLOWED_HOST": "",
        "REPORT_PATH": str(report),
        "EVIDENCE_DIR": str(work / f"{name}_evidence"),
        "STATUS_PATH": str(work / f"{name}_status.json"),
    })
    proc = subprocess.run([sys.executable, str(SCAN_GATE)], env=env)
    return report if proc.returncode == 0 else None


def _fail(message: str) -> int:
    print(f"VATA Sentinel action: FAIL: {message}", file=sys.stderr)
    return 2


def main() -> int:
    repo = Path.cwd().resolve()
    rel = os.environ.get("TARGET_PATH", "").strip() or "."
    severity = os.environ.get("MIN_SEVERITY", "").strip().upper() or "MEDIUM"
    baseline_cfg = os.environ.get("BASELINE_PATH", "").strip()
    base_sha = os.environ.get("PR_BASE_SHA", "").strip()
    out_dir = Path(os.environ.get("OUTPUT_DIR", "").strip() or "vata-output").resolve()

    if severity not in SEVERITIES:
        return _fail(f"unsupported min_severity {severity!r}")
    target = (repo / rel).resolve()
    if Path(rel).is_absolute() or not target.is_relative_to(repo) or not target.is_dir():
        return _fail(f"target_path {rel!r} must be an existing directory inside the checkout")
    if baseline_cfg and not Path(baseline_cfg).is_file():
        return _fail("configured baseline_report_path does not exist")
    if base_sha and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", base_sha):
        return _fail("PR base commit is not a full commit hash")

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vata-action-") as td:
        work = Path(td)
        baseline: Path | None = Path(baseline_cfg).resolve() if baseline_cfg else None
        if baseline is None and base_sha:
            tree = work / "base-tree"
            added = subprocess.run(["git", "worktree", "add", "--detach", str(tree), base_sha],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
            if added.returncode != 0:
                return _fail("cannot check out the PR base commit; use actions/checkout with fetch-depth: 0")
            try:
                base_target = (tree / rel).resolve()
                if base_target.is_relative_to(tree.resolve()) and base_target.is_dir():
                    baseline = _scan(base_target, work, "base")
                    if baseline is None:
                        return 2
                else:
                    print("VATA Sentinel action: target_path is absent from the base commit; treating every finding as new")
            finally:
                subprocess.run(["git", "worktree", "remove", "--force", str(tree)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        current = _scan(target, work, "current")
        if current is None:
            return 2
        cmd = [
            sys.executable, "-I", "-m", "vata_sentinel.cli", "explain-authscan",
            "--current", str(current),
            "--min-severity", severity,
            "--fail-on-new",
            "--out-json", str(out_dir / "authscan_diff.json"),
            "--out-md", str(out_dir / "pr_authscan_summary.md"),
            "--out-sarif", str(out_dir / "authscan_diff.sarif"),
        ]
        if baseline is not None:
            cmd += ["--baseline", str(baseline)]
        proc = subprocess.run(cmd, stdout=subprocess.DEVNULL)
    prefix = target.relative_to(repo).as_posix()
    sarif_path = out_dir / "authscan_diff.sarif"
    if proc.returncode in (0, 4) and prefix != ".":
        sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
        for result in sarif["runs"][0]["results"]:
            loc = result["locations"][0]["physicalLocation"]["artifactLocation"]
            loc["uri"] = quote(prefix, safe="/:") + "/" + loc["uri"]
        sarif_path.write_text(json.dumps(sarif, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = out_dir / "pr_authscan_summary.md"
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if proc.returncode in (0, 4) and summary.is_file():
        text = summary.read_text(encoding="utf-8")
        print(text)
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write(text + "\n")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
