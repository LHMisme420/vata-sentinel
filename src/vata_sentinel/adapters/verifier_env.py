"""Trusted-verifier launch policy (RC3).

Security-critical verifier subprocesses (mcp-siu modules, mcp_authscan.verify and the
mcp-authscan CLI) are launched only as "<interpreter> -I -c <gate> ..." with a sanitized
environment. Python isolated mode (-I) ignores PYTHON* environment variables, disables the
user site-packages directory and does not prepend the current working directory or a script
directory to sys.path. The gate then accepts a verifier module only when it is provided by an
installed, version-constrained distribution of the running interpreter's own environment.

Local source directories, the current working directory, PYTHONPATH, MCP_SIU_PATH and the
siu_repo_path constructor argument are never used to locate a verifier.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

MIN_SIU_VERSION_STR = "0.27.0"
MIN_AUTHSCAN_ENGINE_VERSION_STR = "1.1.61"

# Exit code used by the gate when a verifier is missing, incompatible, or not installed-distribution code.
VERIFIER_UNAVAILABLE_EXIT = 97
PROVENANCE_MARKER = "VATA_VERIFIER_PROVENANCE "

_BLOCKED_ENV_EXACT = {"MCP_SIU_PATH", "MCP_AUTHSCAN_PATH"}
_BLOCKED_ENV_PREFIXES = ("PYTHON",)


def sanitized_subprocess_env() -> dict[str, str]:
    """Return a copy of the environment without import-path or interpreter redirection variables."""
    env: dict[str, str] = {}
    for key, value in os.environ.items():
        upper = key.upper()
        if upper in _BLOCKED_ENV_EXACT or upper.startswith(_BLOCKED_ENV_PREFIXES):
            continue
        env[key] = value
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # The trusted verifier may itself spawn Python grandchildren (mcp-siu runs
    # "python -m mcp_authscan.verify"). Grandchildren do not inherit -I, but they inherit this
    # environment: PYTHONSAFEPATH stops them prepending the working directory to sys.path and
    # PYTHONNOUSERSITE disables user site-packages.
    env["PYTHONSAFEPATH"] = "1"
    return env


def neutral_cwd() -> str:
    """A working directory that contains no project code (the interpreter prefix)."""
    return sys.prefix


def isolated_python(python_executable: str | None = None) -> list[str]:
    """Command prefix that runs the given interpreter (default: this one) in isolated mode."""
    return [python_executable or sys.executable, "-I"]


def parse_provenance(stderr: str | None) -> dict[str, Any] | None:
    """Extract the gate's provenance record from subprocess stderr, if present."""
    for line in (stderr or "").splitlines():
        if line.startswith(PROVENANCE_MARKER):
            try:
                data = json.loads(line[len(PROVENANCE_MARKER):])
            except json.JSONDecodeError:
                return None
            return data if isinstance(data, dict) else None
    return None


def strip_provenance(stderr: str | None) -> str:
    """Remove gate bookkeeping lines from stderr excerpts shown in evidence."""
    kept = [
        line
        for line in (stderr or "").splitlines()
        if not line.startswith(PROVENANCE_MARKER)
    ]
    return "\n".join(kept).strip()


# Executed with -I -c. argv: <mode> <module> [args...]
#   mode "probe": print provenance JSON for mcp_siu and mcp_authscan.verify, run nothing else.
#   mode "module": verify provenance of <module>, then run it as __main__ with [args...].
GATE_SOURCE = r'''
import importlib.metadata as _md
import importlib.util as _u
import json as _json
import os as _os
import runpy as _runpy
import sys as _sys
import sysconfig as _sysconfig

_REQ = {
    "mcp_siu": ("mcp-siu", (0, 27, 0)),
    "mcp_authscan": ("mcp-authscan", (1, 1, 61)),
}
_MARKER = "VATA_VERIFIER_PROVENANCE "


def _semver(text):
    try:
        parts = str(text).split("+")[0].split(".")
        nums = []
        for p in parts[:3]:
            digits = ""
            for ch in p:
                if ch.isdigit():
                    digits += ch
                else:
                    break
            nums.append(int(digits) if digits else 0)
        while len(nums) < 3:
            nums.append(0)
        return tuple(nums)
    except Exception:
        return None


def _norm(p):
    return _os.path.normcase(_os.path.realpath(str(p)))


def _within(path, root):
    try:
        return _os.path.commonpath([path, root]) == root
    except ValueError:
        return False


def _installed_roots(dist):
    roots = []
    for key in ("purelib", "platlib"):
        val = _sysconfig.get_paths().get(key)
        if val:
            roots.append(_norm(val))
    try:
        raw = dist.read_text("direct_url.json")
        if raw:
            info = _json.loads(raw)
            url = str(info.get("url", ""))
            if url.startswith("file://") and (info.get("dir_info") or {}).get("editable"):
                from urllib.parse import unquote as _uq
                from urllib.parse import urlparse as _up
                roots.append(_norm(_uq(_up(url).path)))
    except Exception:
        pass
    return roots


def _provenance(module):
    top = module.split(".")[0]
    dist_name, minimum = _REQ[top]
    info = {"module": module, "distribution": dist_name, "required_minimum": ".".join(map(str, minimum)),
            "installed_version": None, "module_path": None, "authorized": False, "reason": None}
    try:
        dist = _md.distribution(dist_name)
    except Exception:
        info["reason"] = "distribution %s is not installed in this Python environment" % dist_name
        return info
    info["installed_version"] = dist.version
    parsed = _semver(dist.version)
    if parsed is None or parsed < minimum:
        info["reason"] = "installed %s %s is older than required %s" % (dist_name, dist.version, info["required_minimum"])
        return info
    try:
        spec = _u.find_spec(module)
    except Exception as exc:
        spec = None
        info["reason"] = "module %s could not be resolved: %s" % (module, exc.__class__.__name__)
    if spec is None:
        info["reason"] = info["reason"] or "module %s is not importable" % module
        return info
    locations = []
    if spec.origin and spec.origin not in ("built-in", "frozen"):
        locations.append(spec.origin)
    for loc in (spec.submodule_search_locations or []):
        locations.append(loc)
    if not locations:
        info["reason"] = "module %s has no filesystem location" % module
        return info
    info["module_path"] = _os.path.realpath(locations[0])
    roots = _installed_roots(dist)
    for loc in locations:
        n = _norm(loc)
        if not any(_within(n, r) for r in roots):
            info["reason"] = ("module %s resolves to %s, outside the installed %s distribution"
                              % (module, info["module_path"], dist_name))
            return info
    info["authorized"] = True
    return info


def _emit(payload):
    _sys.stderr.write(_MARKER + _json.dumps(payload, sort_keys=True) + "\n")
    _sys.stderr.flush()


_mode = _sys.argv[1]
if _mode == "probe":
    _siu = _provenance("mcp_siu")
    _av = _provenance("mcp_authscan.verify")
    print(_json.dumps({
        "siu_importable": _siu["authorized"],
        "siu_version": _siu["installed_version"],
        "authscan_version": _av["installed_version"],
        "authscan_verify_available": _av["authorized"],
        "provenance": {"mcp_siu": _siu, "mcp_authscan_verify": _av},
    }))
    _sys.exit(0)

_module = _sys.argv[2]
_args = _sys.argv[3:]
if _module.split(".")[0] not in _REQ:
    _sys.stderr.write("VATA_VERIFIER_UNAVAILABLE: module %s is not an approved verifier\n" % _module)
    _sys.exit(97)
_prov = _provenance(_module)
_emit(_prov)
if not _prov["authorized"]:
    _sys.stderr.write("VATA_VERIFIER_UNAVAILABLE: %s\n" % (_prov["reason"] or "verifier not authorized"))
    _sys.exit(97)
_sys.argv = [_module] + _args
_runpy.run_module(_module, run_name="__main__", alter_sys=True)
'''
