"""Checks that project documentation stays consistent with the package."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from vata_sentinel import __version__

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / n for n in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md")] + sorted((ROOT / "docs").glob("*.md"))


def test_relative_doc_links_resolve():
    for doc in DOCS:
        for target in re.findall(r"\]\(([^)\s]+)\)", doc.read_text(encoding="utf-8")):
            if re.match(r"[a-z]+:|#", target):
                continue
            path = (doc.parent / target.split("#")[0]).resolve()
            assert path.exists(), f"{doc.name}: broken link {target}"


def test_license_and_version_match_package():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["version"] == __version__
    assert project["license"]["text"] == "MIT"
    assert (ROOT / "LICENSE").read_text(encoding="utf-8").startswith("MIT License")
    assert project["urls"]["Source"].endswith("/vata-sentinel")


def test_specification_covers_report_fields():
    import json
    schema = json.loads((ROOT / "schemas" / "investigation_report.schema.json").read_text(encoding="utf-8"))
    spec = (ROOT / "docs" / "SPECIFICATION.md").read_text(encoding="utf-8")
    for field in schema["properties"]:
        assert f"`{field}`" in spec, field
    finding = schema["properties"]["qualified_findings"]["items"]["properties"]
    evidence = schema["properties"]["evidence_items"]["items"]["properties"]
    for field in [*finding, *evidence, *finding["verdict"]["enum"]]:
        assert f"`{field}`" in spec, field
