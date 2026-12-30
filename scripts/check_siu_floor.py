#!/usr/bin/env python3
"""mcp-siu floor regression gate for VATA Sentinel.

Fails closed unless all of the following hold:

1. The mcp-siu floor declared in the platform extra of pyproject.toml, the
   runtime verifier gate (MIN_SIU_VERSION_STR and _REQ in
   adapters/verifier_env.py) and the test skip floors all agree and are at
   least REQUIRED_FLOOR (0.28.1). mcp-siu 0.28.0 carries the config_url
   detector that trusted client-supplied x-operator / x-lab-run headers.
2. In a fresh isolated environment containing this checkout plus exactly the
   declared minimum mcp-siu, and in another containing the latest mcp-siu on
   PyPI, the synthetic clean, x-operator and x-lab-run cases are SUPPORTED
   (exit 0 with --strict-exit-codes) and the invalid-token negative control is
   NOT_ESTABLISHED (exit 4).
3. With mcp-siu 0.28.0 installed (below the required floor), the runtime gate
   refuses it: the clean case must not be SUPPORTED.

Checking the declared floor statically matters because installing the latest
mcp-siu satisfies any lowered minimum, so a behavioural run against the latest
release alone cannot see a lowered floor.

Usage:
  python3 scripts/check_siu_floor.py [--repo PATH] [--work-dir DIR]
      [--latest-version X.Y.Z] [--keep-work-dir] [--json-out FILE]

Exit codes: 0 pass, 1 regression detected, 2 gate could not run (also a failure).
Network access to PyPI is required unless --latest-version is given and the
needed mcp-siu / mcp-authscan versions are already cached by pip.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import urllib.request
from pathlib import Path

REQUIRED_FLOOR = (0, 29, 0)
BELOW_FLOOR_VERSION = "0.28.0"
AUTHSCAN_SPEC = "mcp-authscan>=1.1.62"


class GateError(Exception):
    """The gate could not be executed; treated as failure."""


def parse_version(text: str) -> tuple[int, ...]:
    parts = text.strip().split(".")
    if not parts or not all(p.isdigit() for p in parts):
        raise GateError(f"unparseable version {text!r}")
    return tuple(int(p) for p in parts)


def vstr(v: tuple[int, ...]) -> str:
    return ".".join(str(x) for x in v)


def declared_floors(repo: Path) -> dict[str, tuple[int, ...] | None]:
    floors: dict[str, tuple[int, ...] | None] = {}
    data = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    platform = data.get("project", {}).get("optional-dependencies", {}).get("platform", [])
    found = None
    for dep in platform:
        m = re.match(r"\s*mcp-siu\s*>=\s*([0-9][0-9.]*)\s*$", dep)
        if m:
            found = parse_version(m.group(1))
    floors["pyproject.platform"] = found

    gate = (repo / "src/vata_sentinel/adapters/verifier_env.py").read_text(encoding="utf-8")
    m = re.search(r'^MIN_SIU_VERSION_STR\s*=\s*"([0-9.]+)"', gate, re.M)
    floors["verifier_env.MIN_SIU_VERSION_STR"] = parse_version(m.group(1)) if m else None
    m = re.search(r'"mcp_siu"\s*:\s*\(\s*"mcp-siu"\s*,\s*\(([0-9,\s]+)\)\s*\)', gate)
    floors["verifier_env._REQ"] = tuple(int(x) for x in m.group(1).split(",") if x.strip()) if m else None

    conftest = (repo / "tests/conftest.py").read_text(encoding="utf-8")
    m = re.search(r'version\.split\("\."\)\[:3\]\)\s*>=\s*\(([0-9,\s]+)\)', conftest)
    floors["tests.conftest"] = tuple(int(x) for x in m.group(1).split(",") if x.strip()) if m else None

    rc3 = (repo / "tests/test_rc3_verifier_isolation.py").read_text(encoding="utf-8")
    m = re.search(r"t\(siu\)\s*>=\s*\(([0-9,\s]+)\)", rc3)
    floors["tests.test_rc3_verifier_isolation"] = (
        tuple(int(x) for x in m.group(1).split(",") if x.strip()) if m else None
    )
    return floors


def latest_pypi_version(package: str) -> str:
    if package != "mcp-siu":
        raise GateError(f"unsupported PyPI package lookup: {package!r}")
    try:
        with urllib.request.urlopen("https://pypi.org/pypi/mcp-siu/json", timeout=30) as resp:
            payload = json.load(resp)
    except Exception as exc:  # noqa: BLE001 - fail closed on any lookup error
        raise GateError(f"could not read latest {package} version from PyPI: {type(exc).__name__}") from exc
    stable = []
    for v, files in payload.get("releases", {}).items():
        if not files or all(f.get("yanked") for f in files):
            continue
        try:
            stable.append((parse_version(v), v))
        except GateError:
            continue
    if not stable:
        raise GateError(f"no stable {package} releases found")
    return max(stable)[1]


def run(cmd: list[str], cwd: Path | None = None, log: Path | None = None) -> int:
    env = dict(os.environ)
    for key in ("PYTHONPATH", "PYTHONHOME", "MCP_SIU_PATH"):
        env.pop(key, None)
    proc = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if log is not None:
        log.write_text(proc.stdout, encoding="utf-8")
    return proc.returncode


def make_env(work: Path, name: str, repo: Path, siu_version: str) -> tuple[Path, str, str]:
    venv = work / name
    if venv.exists():
        shutil.rmtree(venv)
    rc = run([sys.executable, "-m", "venv", str(venv)], log=work / f"{name}.venv.log")
    if rc != 0:
        raise GateError(f"venv creation failed for {name}")
    py = venv / "bin" / "python"
    rc = run(
        [str(py), "-m", "pip", "install", "-q", str(repo), f"mcp-siu=={siu_version}", AUTHSCAN_SPEC],
        log=work / f"{name}.pip.log",
    )
    if rc != 0:
        raise GateError(f"install failed for {name} (mcp-siu=={siu_version}); see {work / (name + '.pip.log')}")
    rc = run(
        [
            str(py),
            "-c",
            "import importlib.metadata as m, json; print(json.dumps({n: m.version(n) for n in ('vata-sentinel', 'mcp-siu', 'mcp-authscan')}))",
        ],
        log=work / f"{name}.versions.json",
    )
    if rc != 0:
        raise GateError(f"version query failed for {name}")
    versions = json.loads((work / f"{name}.versions.json").read_text(encoding="utf-8"))
    if versions["mcp-siu"] != siu_version:
        raise GateError(f"{name}: installed mcp-siu {versions['mcp-siu']} != requested {siu_version}")
    return venv, versions["vata-sentinel"], versions["mcp-authscan"]


def run_cases(venv: Path, repo: Path, work: Path, label: str) -> dict[str, dict]:
    fixtures = repo / "tests/fixtures/siu_floor"
    expectations = json.loads((fixtures / "expectations.json").read_text(encoding="utf-8"))
    results: dict[str, dict] = {}
    for case in expectations["cases"]:
        incident = fixtures / case["dir"] / "incident.json"
        if not incident.is_file():
            raise GateError(f"missing fixture {incident}")
        out = work / f"{label}.{case['name']}.report.json"
        if out.exists():
            out.unlink()
        rc = run(
            [
                str(venv / "bin" / "vata-sentinel"),
                "investigate",
                str(incident),
                "--provider",
                "deterministic",
                "--strict-exit-codes",
                "--out-json",
                str(out),
            ],
            cwd=work,
            log=work / f"{label}.{case['name']}.log",
        )
        verdicts: dict[str, str] = {}
        if out.is_file():
            try:
                report = json.loads(out.read_text(encoding="utf-8"))
                verdicts = {f["claim_id"]: f["verdict"] for f in report.get("qualified_findings", [])}
            except Exception:  # noqa: BLE001
                verdicts = {}
        results[case["name"]] = {
            "exit": rc,
            "verdicts": verdicts,
            "expected_exit": case["expected_exit"],
            "expected_verdicts": case["expected_verdicts"],
            "direction": case["direction"],
            "ok": rc == case["expected_exit"] and verdicts == case["expected_verdicts"],
        }
    if not results:
        raise GateError("no fixture cases were run")
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--work-dir", type=Path, default=None)
    ap.add_argument("--latest-version", default=None, help="Skip the PyPI lookup and use this mcp-siu version as latest.")
    ap.add_argument("--keep-work-dir", action="store_true")
    ap.add_argument("--json-out", type=Path, default=None)
    args = ap.parse_args()

    repo = args.repo.resolve()
    summary: dict = {"repo": str(repo), "required_floor": vstr(REQUIRED_FLOOR), "failures": [], "environments": {}}
    work = args.work_dir.resolve() if args.work_dir else Path(tempfile.mkdtemp(prefix="siu-floor-gate-"))
    work.mkdir(parents=True, exist_ok=True)
    summary["work_dir"] = str(work)
    status = 0
    try:
        floors = declared_floors(repo)
        summary["declared_floors"] = {k: (vstr(v) if v else None) for k, v in floors.items()}
        for name, value in floors.items():
            if value is None:
                summary["failures"].append(f"{name}: mcp-siu floor not found (fail closed)")
            elif value < REQUIRED_FLOOR:
                summary["failures"].append(
                    f"{name}: declared mcp-siu floor {vstr(value)} is below required {vstr(REQUIRED_FLOOR)}"
                )
        present = {v for v in floors.values() if v is not None}
        if len(present) > 1:
            summary["failures"].append(
                "declared mcp-siu floors disagree: " + ", ".join(f"{k}={vstr(v)}" for k, v in floors.items() if v)
            )
        declared_min = floors.get("pyproject.platform")
        if declared_min is None:
            raise GateError("platform extra does not declare mcp-siu>=X.Y.Z")

        latest = args.latest_version or latest_pypi_version("mcp-siu")
        summary["latest_mcp_siu"] = latest
        if parse_version(latest) < declared_min:
            summary["failures"].append(f"latest mcp-siu {latest} is older than declared minimum {vstr(declared_min)}")

        for label, siu in (("declared-minimum", vstr(declared_min)), ("latest", latest)):
            venv, sentinel_v, authscan_v = make_env(work, f"env-{label}-{siu}", repo, siu)
            cases = run_cases(venv, repo, work, label)
            summary["environments"][label] = {
                "mcp_siu": siu,
                "vata_sentinel": sentinel_v,
                "mcp_authscan": authscan_v,
                "cases": cases,
            }
            for cname, res in cases.items():
                if not res["ok"]:
                    summary["failures"].append(
                        f"{label} (mcp-siu {siu}) case {cname}: exit {res['exit']} verdicts {res['verdicts']}; "
                        f"expected exit {res['expected_exit']} verdicts {res['expected_verdicts']}"
                    )

        # Below-floor probe: mcp-siu 0.28.0 must be refused by the runtime gate.
        venv, sentinel_v, authscan_v = make_env(work, f"env-below-floor-{BELOW_FLOOR_VERSION}", repo, BELOW_FLOOR_VERSION)
        cases = run_cases(venv, repo, work, "below-floor")
        clean = cases["clean"]
        refused = bool(clean["verdicts"]) and all(v != "SUPPORTED" for v in clean["verdicts"].values())
        summary["environments"]["below-floor"] = {
            "mcp_siu": BELOW_FLOOR_VERSION,
            "vata_sentinel": sentinel_v,
            "mcp_authscan": authscan_v,
            "cases": cases,
            "clean_refused": refused,
        }
        if not refused:
            summary["failures"].append(
                f"below-floor probe (mcp-siu {BELOW_FLOOR_VERSION}): runtime gate ran the clean case to "
                f"{clean['verdicts']} (exit {clean['exit']}); expected refusal"
            )
        status = 1 if summary["failures"] else 0
    except GateError as exc:
        summary["failures"].append(f"gate error: {exc}")
        status = 2
    finally:
        if not args.keep_work_dir and args.work_dir is None:
            shutil.rmtree(work, ignore_errors=True)

    summary["result"] = "PASS" if status == 0 else "FAIL"
    text = json.dumps(summary, indent=2, sort_keys=True)
    if args.json_out:
        args.json_out.write_text(text + "\n", encoding="utf-8")
    print(f"mcp-siu floor gate: {summary['result']}")
    print("declared floors: " + json.dumps(summary.get("declared_floors", {}), sort_keys=True))
    for label, envinfo in summary["environments"].items():
        row = ", ".join(
            f"{c}={('refused' if not any(v == 'SUPPORTED' for v in r['verdicts'].values()) else 'NOT-REFUSED') if label == 'below-floor' else ('ok' if r['ok'] else 'WRONG')}(exit {r['exit']}: {'/'.join(r['verdicts'].values()) or 'no-report'})"
            for c, r in envinfo["cases"].items()
        )
        extra = f" clean_refused={envinfo['clean_refused']}" if "clean_refused" in envinfo else ""
        print(f"  {label} [mcp-siu {envinfo['mcp_siu']}]: {row}{extra}")
    for f in summary["failures"]:
        print("  FAIL: " + f)
    return status


if __name__ == "__main__":
    sys.exit(main())
