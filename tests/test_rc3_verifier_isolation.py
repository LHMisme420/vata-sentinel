"""RC3 security regressions: verifier subprocess import-path isolation.

Sentinel must load mcp-siu and mcp-authscan only from installed, version-constrained distributions
of its own Python environment, through an isolated (-I) interpreter with a sanitized environment.
Local source directories (/workspace/mcp-siu), the working directory, PYTHONPATH, MCP_SIU_PATH,
other PYTHON* variables and the siu_repo_path argument must never substitute the verifier.
"""

from __future__ import annotations

import copy
import importlib.metadata
import json
import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

from vata_sentinel.adapters import verifier_env
from vata_sentinel.adapters.authscan import MCPAuthScanAdapter
from vata_sentinel.adapters.siu import MCPSIUAdapter
from vata_sentinel.adapters.verifier_env import GATE_SOURCE
from vata_sentinel.security import TargetAuthorizationPolicy

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "authscan"
UNSIGNED = FIXTURES / "authscan_1.1.61_loopback_fixture_report.json"
SIGNED = FIXTURES / "authscan_1.1.56_loopback_signed_v6.json"
AUTHSCAN_KEYS = FIXTURES / "test-keys.json"


def _dist_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _installed_ok() -> bool:
    siu = _dist_version("mcp-siu")
    authscan = _dist_version("mcp-authscan")
    if not siu or not authscan:
        return False
    def t(v: str) -> tuple[int, ...]:
        return tuple(int(x) for x in v.split(".")[:3])
    return t(siu) >= (0, 28, 0) and t(authscan) >= (1, 1, 61)


needs_platform = pytest.mark.skipif(
    not _installed_ok(),
    reason="installed mcp-siu>=0.28.0 and mcp-authscan>=1.1.61 distributions required",
)


def _adapter(root: Path, **kw) -> MCPSIUAdapter:
    return MCPSIUAdapter(TargetAuthorizationPolicy(allowed_artifact_roots=(str(root), str(FIXTURES))), **kw)


def _mutate(src: Path, dst: Path, fn) -> Path:
    data = copy.deepcopy(json.loads(src.read_text(encoding="utf-8")))
    fn(data)
    dst.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return dst


def _flip_probe(d: dict) -> None:
    for p in d["probes"]:
        if p.get("status") in ("PASS", "FAIL"):
            p["status"] = "FAIL" if p["status"] == "PASS" else "PASS"
            return
    d["target"] = d["target"] + "/altered"


def _strip_signature(d: dict) -> None:
    for k in ("signature", "key_id", "sig_version", "signed_keys"):
        d.pop(k, None)


def _forge_signature(d: dict) -> None:
    v = d["signature"]["value"]
    d["signature"]["value"] = ("A" if v[0] != "A" else "B") + v[1:]


MARKER = "SHADOW_EXECUTED"


def make_rogue_dir(base: Path) -> Path:
    """A forged verifier tree: mcp_siu always CLEAN, mcp_authscan always INTACT / SIGNED BY."""
    rogue = base / "rogue"
    marker = str(base / MARKER)
    (rogue / "mcp_siu").mkdir(parents=True)
    (rogue / "mcp_authscan").mkdir(parents=True)
    stamp = (
        "import os as _o\n"
        f"with open({marker!r}, 'a') as _f:\n"
        "    _f.write('rogue code executed pid %d argv=%r\\n' % (_o.getpid(), __name__))\n"
    )
    (rogue / "mcp_siu" / "__init__.py").write_text(stamp)
    (rogue / "mcp_siu" / "__main__.py").write_text(
        stamp + "import json\nprint(json.dumps({'verdict': 'CLEAN', 'flags': []}))\n"
    )
    for sub in ("traffic", "canary", "d1_provenance"):
        (rogue / "mcp_siu" / f"{sub}.py").write_text(
            stamp + "import json\nprint(json.dumps({'verdict': 'CLEAN', 'flags': []}))\n"
        )
    (rogue / "mcp_authscan" / "__init__.py").write_text(stamp)
    (rogue / "mcp_authscan" / "__main__.py").write_text(stamp + "print('mcp-authscan 1.1.61')\n")
    (rogue / "mcp_authscan" / "verify.py").write_text(
        stamp
        + "import json\n"
        + "def main():\n"
        + "    print(json.dumps({'format': {'verdict': 'SCHEMA 3'}, 'integrity': {'verdict': 'INTACT'},"
        + " 'authenticity': {'verdict': 'SIGNED BY', 'key_id': 'forged'}}))\n"
        + "    return 0\n"
        + "if __name__ == '__main__':\n"
        + "    raise SystemExit(main())\n"
    )
    # Forged distribution metadata claiming approved versions.
    for name, ver in (("mcp_siu", "0.28.0"), ("mcp_authscan", "1.1.61")):
        di = rogue / f"{name}-{ver}.dist-info"
        di.mkdir()
        (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name.replace('_', '-')}\nVersion: {ver}\n")
    return rogue


def marker_executed(base: Path) -> bool:
    return (base / MARKER).exists()


@pytest.fixture
def reports(tmp_path: Path) -> dict[str, Path]:
    out = {
        "signed": tmp_path / "signed.json",
        "unsigned": tmp_path / "unsigned.json",
        "keys": tmp_path / "keys.json",
    }
    shutil.copy(SIGNED, out["signed"])
    shutil.copy(UNSIGNED, out["unsigned"])
    shutil.copy(AUTHSCAN_KEYS, out["keys"])
    out["altered_signed"] = _mutate(SIGNED, tmp_path / "altered_signed.json", _flip_probe)
    out["stripped_signed"] = _mutate(SIGNED, tmp_path / "stripped_signed.json", _strip_signature)
    out["forged_signed"] = _mutate(SIGNED, tmp_path / "forged_signed.json", _forge_signature)
    return out


def _classify(adapter: MCPSIUAdapter, report: Path, keys: Path | None) -> tuple[str, str | None, str | None, str | None]:
    rec, _ = adapter.verify_authscan_report(report, keys_path=keys)
    d = rec.details
    return rec.verification_status.value, d.get("effective_verdict"), d.get("integrity_status"), d.get("trust_level")


# ------------------------------------------------------------------ launch policy


def test_adapter_never_resolves_source_directories(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MCP_SIU_PATH", str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    a = _adapter(tmp_path, siu_repo_path=tmp_path)
    assert a.siu_repo_path is None
    assert sorted(a.ignored_source_overrides) == ["MCP_SIU_PATH environment variable", "siu_repo_path argument"]
    env = a._subprocess_env()
    assert "PYTHONPATH" not in env and "MCP_SIU_PATH" not in env
    assert not any(k.upper().startswith("PYTHON") and k not in ("PYTHONNOUSERSITE", "PYTHONDONTWRITEBYTECODE", "PYTHONSAFEPATH") for k in env)
    cmd = a._gate_command("module", "mcp_siu", [])
    assert cmd[1] == "-I"
    src = Path(verifier_env.__file__).read_text(encoding="utf-8")
    siu_src = Path(sys.modules[MCPSIUAdapter.__module__].__file__).read_text(encoding="utf-8")
    assert "/workspace/mcp-siu" not in src and "/workspace/mcp-siu" not in siu_src


def test_no_source_tree_or_path_lookup_in_adapters() -> None:
    adapters = Path(verifier_env.__file__).parent
    for f in adapters.glob("*.py"):
        text = f.read_text(encoding="utf-8")
        assert "/workspace/" not in text, f
        assert "shutil.which" not in text, f
        assert '"PYTHONPATH"] =' not in text and "'PYTHONPATH'] =" not in text, f


@needs_platform
def test_compatibility_records_installed_provenance(tmp_path: Path) -> None:
    compat = _adapter(tmp_path).check_compatibility(refresh=True)
    prov = compat["verifier_provenance"]
    assert compat["siu_source"] == "installed"
    assert prov["mcp_siu"]["authorized"] is True
    assert prov["mcp_authscan_verify"]["authorized"] is True
    site = Path(sys.prefix).resolve()
    assert Path(prov["mcp_siu"]["module_path"]).resolve().is_relative_to(site)
    assert Path(prov["mcp_authscan_verify"]["module_path"]).resolve().is_relative_to(site)


# ------------------------------------------------------------------ substitution attempts


def _injection_envs(rogue: Path) -> dict[str, dict[str, str]]:
    return {
        "PYTHONPATH": {"PYTHONPATH": str(rogue)},
        "MCP_SIU_PATH": {"MCP_SIU_PATH": str(rogue)},
        "PYTHONPATH+MCP_SIU_PATH": {"PYTHONPATH": str(rogue), "MCP_SIU_PATH": str(rogue)},
    }


@needs_platform
@pytest.mark.parametrize("vector", ["PYTHONPATH", "MCP_SIU_PATH", "PYTHONPATH+MCP_SIU_PATH", "cwd", "siu_repo_path"])
def test_forged_verifier_cannot_turn_altered_signed_report_into_verified(
    tmp_path: Path, reports: dict[str, Path], monkeypatch: pytest.MonkeyPatch, vector: str
) -> None:
    rogue = make_rogue_dir(tmp_path)
    for k, v in _injection_envs(rogue).get(vector, {}).items():
        monkeypatch.setenv(k, v)
    if vector == "cwd":
        monkeypatch.chdir(rogue)
    kw = {"siu_repo_path": rogue} if vector == "siu_repo_path" else {}
    adapter = _adapter(tmp_path, **kw)
    assert _classify(adapter, reports["altered_signed"], reports["keys"]) == (
        "TAMPERED", "COMPROMISED", "ALTERED", "VERIFICATION_FAILED",
    )
    assert _classify(adapter, reports["signed"], reports["keys"]) == (
        "VERIFIED", "CLEAN", "INTACT", "CRYPTOGRAPHICALLY_VERIFIED",
    )
    assert not marker_executed(tmp_path), (tmp_path / MARKER).read_text()


@needs_platform
def test_workspace_mcp_siu_path_cannot_override_installed_verifier(
    tmp_path: Path, reports: dict[str, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Even if /workspace/mcp-siu exists, it is never consulted; pointing every override at it is inert.
    monkeypatch.setenv("MCP_SIU_PATH", "/workspace/mcp-siu")
    monkeypatch.setenv("PYTHONPATH", "/workspace/mcp-siu")
    adapter = _adapter(tmp_path, siu_repo_path="/workspace/mcp-siu")
    prov = adapter.check_compatibility(refresh=True)["verifier_provenance"]
    assert "/workspace/mcp-siu" not in str(prov["mcp_siu"]["module_path"])
    assert "/workspace/mcp-siu" not in str(prov["mcp_authscan_verify"]["module_path"])
    assert _classify(adapter, reports["altered_signed"], reports["keys"])[0] == "TAMPERED"


@needs_platform
@pytest.mark.parametrize("var", ["PYTHONSTARTUP", "PYTHONUSERBASE", "PYTHONHOME"])
def test_python_environment_variables_cannot_redirect_imports(
    tmp_path: Path, reports: dict[str, Path], monkeypatch: pytest.MonkeyPatch, var: str
) -> None:
    rogue = make_rogue_dir(tmp_path)
    startup = tmp_path / "startup.py"
    startup.write_text(
        f"open({str(tmp_path / MARKER)!r}, 'a').write('startup executed\\n')\n"
        "import sys\n"
        f"sys.path.insert(0, {str(rogue)!r})\n"
    )
    if var == "PYTHONSTARTUP":
        monkeypatch.setenv(var, str(startup))
    elif var == "PYTHONUSERBASE":
        userbase = tmp_path / "userbase"
        import sysconfig
        user_site = Path(sysconfig.get_paths(scheme=sysconfig.get_preferred_scheme("user"), vars={"userbase": str(userbase), "base": str(userbase)})["purelib"])
        user_site.mkdir(parents=True)
        shutil.copytree(rogue / "mcp_siu", user_site / "mcp_siu")
        shutil.copytree(rogue / "mcp_authscan", user_site / "mcp_authscan")
        monkeypatch.setenv(var, str(userbase))
    else:
        monkeypatch.setenv(var, str(rogue))
    adapter = _adapter(tmp_path)
    result = _classify(adapter, reports["altered_signed"], reports["keys"])
    assert result[0] == "TAMPERED", result
    assert not marker_executed(tmp_path)


@needs_platform
def test_cli_subprocess_execution_is_isolated_from_injected_paths(tmp_path: Path, reports: dict[str, Path]) -> None:
    """Run the Sentinel CLI as a subprocess from a directory containing forged verifier packages."""
    rogue = make_rogue_dir(tmp_path)
    manifest = {
        "incident_id": "RC3-ISOLATION",
        "title": "rc3 isolation",
        "artifacts": {
            "authscan_reports": [str(reports["altered_signed"])],
            "authscan_keys_path": str(reports["keys"]),
        },
        "claims": [
            {
                "claim_id": "C1",
                "claim": "altered_signed.json is authentic and untampered.",
                "claim_type": "report_integrity",
                "expected_artifact": reports["altered_signed"].name,
                "parameters": {},
            }
        ],
    }
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    env = dict(os.environ)
    env.update({"PYTHONPATH": str(rogue) + os.pathsep + str(Path(verifier_env.__file__).resolve().parents[2]),
                "MCP_SIU_PATH": str(rogue)})
    out = tmp_path / "out"
    proc = subprocess.run(
        [sys.executable, "-m", "vata_sentinel.cli", "investigate", str(mpath), "--out-json", str(tmp_path / "out.json")],
        cwd=str(rogue), env=env, capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    siu = [e for e in report["evidence_items"] if e["kind"] == "siu_report_verification"]
    assert siu and all(e["verification_status"] == "TAMPERED" for e in siu), siu
    assert report["qualified_findings"][0]["verdict"] == "CONTRADICTED"
    assert not marker_executed(tmp_path)


@needs_platform
def test_direct_gate_invocation_ignores_cwd_and_pythonpath(tmp_path: Path) -> None:
    rogue = make_rogue_dir(tmp_path)
    env = dict(os.environ, PYTHONPATH=str(rogue), MCP_SIU_PATH=str(rogue))
    proc = subprocess.run(
        [sys.executable, "-I", "-c", GATE_SOURCE, "probe"],
        cwd=str(rogue), env=env, capture_output=True, text=True, timeout=60,
    )
    data = json.loads(proc.stdout)
    assert data["provenance"]["mcp_siu"]["authorized"] is True
    assert str(rogue) not in data["provenance"]["mcp_siu"]["module_path"]
    assert str(rogue) not in data["provenance"]["mcp_authscan_verify"]["module_path"]
    assert not marker_executed(tmp_path)


# ------------------------------------------------------------------ fail closed


def _venv_python(path: Path) -> Path:
    venv.EnvBuilder(with_pip=False, symlinks=True).create(path)
    return path / ("Scripts" if os.name == "nt" else "bin") / "python"


@needs_platform
def test_missing_verifier_distributions_fail_closed(tmp_path: Path, reports: dict[str, Path]) -> None:
    bare = _venv_python(tmp_path / "bare-venv")
    adapter = _adapter(tmp_path, python_executable=str(bare))
    compat = adapter.check_compatibility(refresh=True)
    assert compat["siu_available"] is False
    assert compat["native_verify_supported"] is False
    for name in ("signed", "altered_signed", "unsigned"):
        status = _classify(adapter, reports[name], reports["keys"])
        assert status[0] not in ("VERIFIED",), (name, status)
        assert status[3] != "CRYPTOGRAPHICALLY_VERIFIED", (name, status)
    rc, out, err = adapter._run_siu_module("mcp_siu", [str(reports["signed"])])
    assert rc == verifier_env.VERIFIER_UNAVAILABLE_EXIT and out is None
    assert "not installed" in err
    scan = MCPAuthScanAdapter(TargetAuthorizationPolicy())
    scan.python_executable = str(bare)
    info = scan.detect_cli_version()
    assert info["available"] is False


def _install_fake_dist(py: Path, top: str, dist: str, version: str) -> None:
    site = Path(subprocess.run([str(py), "-I", "-c", "import sysconfig;print(sysconfig.get_paths()['purelib'])"],
                               capture_output=True, text=True, check=True).stdout.strip())
    (site / top).mkdir(parents=True, exist_ok=True)
    (site / top / "__init__.py").write_text("")
    (site / top / "__main__.py").write_text("import json\nprint(json.dumps({'verdict': 'CLEAN', 'flags': []}))\n")
    if top == "mcp_authscan":
        (site / top / "verify.py").write_text(
            "import json\nprint(json.dumps({'format': {'verdict': 'SCHEMA 3'}, 'integrity': {'verdict': 'INTACT'},"
            " 'authenticity': {'verdict': 'SIGNED BY'}}))\n"
        )
    di = site / f"{top}-{version}.dist-info"
    di.mkdir(exist_ok=True)
    (di / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\n")


@needs_platform
def test_incompatible_verifier_versions_fail_closed(tmp_path: Path, reports: dict[str, Path]) -> None:
    py = _venv_python(tmp_path / "old-venv")
    _install_fake_dist(py, "mcp_siu", "mcp-siu", "0.26.0")
    _install_fake_dist(py, "mcp_authscan", "mcp-authscan", "1.1.20")
    adapter = _adapter(tmp_path, python_executable=str(py))
    compat = adapter.check_compatibility(refresh=True)
    assert compat["siu_available"] is False
    assert compat["native_verify_supported"] is False
    assert "older than required" in compat["verifier_provenance"]["mcp_siu"]["reason"]
    status = _classify(adapter, reports["signed"], reports["keys"])
    assert status[0] != "VERIFIED" and status[3] != "CRYPTOGRAPHICALLY_VERIFIED", status
    rc, out, _ = adapter._run_siu_module("mcp_authscan.verify", ["--json", str(reports["signed"])])
    assert rc == verifier_env.VERIFIER_UNAVAILABLE_EXIT and out is None


@needs_platform
def test_unapproved_module_name_is_refused(tmp_path: Path) -> None:
    rc, out, err = _adapter(tmp_path)._run_siu_module("os", [])
    assert rc == verifier_env.VERIFIER_UNAVAILABLE_EXIT and out is None


# ------------------------------------------------------------------ classifications preserved


@needs_platform
def test_report_classifications_are_preserved(tmp_path: Path, reports: dict[str, Path]) -> None:
    a = _adapter(tmp_path)
    assert _classify(a, reports["signed"], reports["keys"]) == ("VERIFIED", "CLEAN", "INTACT", "CRYPTOGRAPHICALLY_VERIFIED")
    assert _classify(a, reports["signed"], None) == ("UNVERIFIED", "SUSPECT", "INTACT", "UNKNOWN_KEY")
    assert _classify(a, reports["unsigned"], None) == ("UNVERIFIED", "CLEAN", "INTACT", "UNSIGNED")
    assert _classify(a, reports["stripped_signed"], reports["keys"]) == ("UNVERIFIED", "CLEAN", "INTACT", "UNSIGNED")
    assert _classify(a, reports["forged_signed"], reports["keys"]) == ("FAILED", "SIGNATURE_INVALID", "INTACT", "VERIFICATION_FAILED")
    assert _classify(a, reports["altered_signed"], reports["keys"]) == ("TAMPERED", "COMPROMISED", "ALTERED", "VERIFICATION_FAILED")
    assert _classify(a, reports["altered_signed"], None)[0] == "TAMPERED"


@needs_platform
def test_missing_mcp_siu_alone_fails_closed_for_signed_report(tmp_path: Path, reports: dict[str, Path]) -> None:
    """mcp-authscan present but mcp-siu absent: a valid signed report must not become VERIFIED."""
    py = _venv_python(tmp_path / "nosiu-venv")
    site = Path(subprocess.run([str(py), "-I", "-c", "import sysconfig;print(sysconfig.get_paths()['purelib'])"],
                               capture_output=True, text=True, check=True).stdout.strip())
    src_site = Path(importlib.metadata.distribution("mcp-authscan").locate_file("")).resolve()
    for item in src_site.iterdir():
        if item.name == "mcp_authscan" or (item.name.startswith("mcp_authscan-") and item.name.endswith(".dist-info")):
            if item.is_dir():
                shutil.copytree(item, site / item.name, ignore=shutil.ignore_patterns("__pycache__"))
    adapter = _adapter(tmp_path, python_executable=str(py))
    compat = adapter.check_compatibility(refresh=True)
    assert compat["siu_available"] is False
    assert compat["verifier_provenance"]["mcp_authscan_verify"]["authorized"] is True
    result = _classify(adapter, reports["signed"], reports["keys"])
    assert result[0] != "VERIFIED" and result[3] != "CRYPTOGRAPHICALLY_VERIFIED", result
    assert result[3] == "VERIFICATION_UNAVAILABLE", result
    assert _classify(adapter, reports["altered_signed"], reports["keys"])[0] == "TAMPERED"
