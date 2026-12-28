"""Keeps the README and quickstart docs in step with the package."""

from __future__ import annotations

import argparse
import re
import tomllib
from pathlib import Path

import pytest

from vata_sentinel import __version__, cli

ROOT = Path(__file__).resolve().parents[1]
INSTALL_DOCS = ["README.md", "docs/OPERATOR_QUICKSTART.md", "docs/INTEGRATIONS.md"]
MIN_INSTALL = "0.8.0"


def _parser() -> argparse.ArgumentParser:
    captured: list[argparse.ArgumentParser] = []

    class Stop(Exception):
        pass

    def grab(self, *a, **k):
        captured.append(self)
        raise Stop

    original = argparse.ArgumentParser.parse_args
    argparse.ArgumentParser.parse_args = grab
    try:
        with pytest.raises(Stop):
            cli.main([])
    finally:
        argparse.ArgumentParser.parse_args = original
    return captured[0]


def _commands() -> dict[str, argparse.ArgumentParser]:
    for action in _parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    raise AssertionError("no subcommands")


def _options(p: argparse.ArgumentParser) -> set[str]:
    return {o for a in p._actions for o in a.option_strings}


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _floors() -> dict[str, str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return dict(dep.split(">=") for dep in project["optional-dependencies"]["platform"])


def test_readme_does_not_pin_a_stale_version():
    readme = _text("README.md")
    # 0.1.0 is the archived validation package.
    allowed = {__version__, "0.1.0", *_floors().values()}
    for v in re.findall(r"(?<![\w.])v?(\d+\.\d+\.\d+)(?![\w.])", readme):
        assert v in allowed, f"README mentions version {v}; package is {__version__}"
    assert not re.search(r"git checkout v?\d", readme)


def test_readme_dependency_floors_match_package():
    readme = _text("README.md")
    for name, floor in _floors().items():
        for v in re.findall(re.escape(name) + r"`?\s*\(?>=(\d+\.\d+\.\d+)", readme):
            assert v == floor, f"README says {name}>={v}; package says {floor}"


@pytest.mark.parametrize("doc", INSTALL_DOCS)
def test_install_instructions_require_documented_release(doc):
    installs = [l.strip() for l in _text(doc).splitlines() if "pip install" in l and "vata-sentinel" in l]
    assert installs, f"{doc} has no install command"
    for line in installs:
        m = re.search(r'"vata-sentinel\[platform\]>=(\d+\.\d+\.\d+)"', line)
        assert m, f"{doc}: install must set a minimum version: {line}"
        as_tuple = lambda v: tuple(int(x) for x in v.split("."))
        assert as_tuple(MIN_INSTALL) <= as_tuple(m.group(1)) <= as_tuple(__version__), f"{doc}: {line}"


@pytest.mark.parametrize("doc", INSTALL_DOCS + ["docs/SKILLS_SH.md", "docs/SPECIFICATION.md", "docs/AGENT_WORKFLOW.md"])
def test_documented_commands_and_flags_exist(doc):
    commands = _commands()
    text = _text(doc).replace("\\\n", " ")
    found = 0
    for m in re.finditer(r"vata-sentinel ([a-z][a-z0-9-]*)([^\n`]*)", text):
        cmd, rest = m.group(1), m.group(2)
        found += 1
        assert cmd in commands, f"{doc}: unknown command {cmd}"
        opts = _options(commands[cmd])
        for flag in re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", rest):
            assert flag in opts, f"{doc}: {cmd} has no {flag}"
    assert found, f"{doc} shows no commands"
    for flag in re.findall(r"vata-sentinel (--[a-z-]+)", text):
        assert flag in _options(_parser())


def test_readme_command_table_lists_real_commands():
    commands = _commands()
    section = _text("README.md").split("## What it does", 1)[1].split("\n## ", 1)[0]
    listed = re.findall(r"`([a-z][a-z0-9-]*)`", section)
    assert listed
    for cmd in listed:
        assert cmd in commands, cmd
