"""Resolution of packaged runtime resources (JSON Schema and bundled demo dataset).

Resources are always resolved from the installed ``vata_sentinel`` package via
``importlib.resources`` so that an installed wheel works from any working
directory. The repository-root ``schemas/`` and ``examples/`` copies are only a
fallback for unusual source layouts, and an explicit caller-supplied path always
takes precedence.
"""

from __future__ import annotations

import atexit
import shutil
import tempfile
from importlib import resources
from typing import Any as Traversable  # importlib resource handle (avoids version-specific abc import)
from pathlib import Path

SCHEMA_FILENAME = "investigation_report.schema.json"
DEMO_MANIFEST_FILENAME = "incident_manifest.json"


class ResourceUnavailableError(RuntimeError):
    """A required packaged or explicitly supplied resource is missing or malformed."""


def _packaged(*parts: str) -> Traversable:
    node: Traversable = resources.files("vata_sentinel").joinpath("data")
    for part in parts:
        node = node.joinpath(part)
    return node


def _source_tree_root() -> Path:
    # src/vata_sentinel/resources.py -> repository root (editable / source checkout only)
    return Path(__file__).resolve().parents[2]


def _materialize_dir(node: Traversable) -> Path:
    if isinstance(node, Path):
        return node
    tmp = Path(tempfile.mkdtemp(prefix="vata-sentinel-data-"))
    atexit.register(shutil.rmtree, tmp, True)

    def _copy(src: Traversable, dst: Path) -> None:
        dst.mkdir(parents=True, exist_ok=True)
        for child in src.iterdir():
            if child.is_dir():
                _copy(child, dst / child.name)
            else:
                (dst / child.name).write_bytes(child.read_bytes())

    _copy(node, tmp)
    return tmp


def load_report_schema_text(schema_path: str | Path | None = None) -> tuple[str, str]:
    """Return (schema JSON text, human-readable source label).

    An explicit ``schema_path`` is authoritative: if it is missing, that is an error
    (never silently replaced by the packaged schema).
    """
    if schema_path is not None:
        p = Path(schema_path)
        if not p.is_file():
            raise ResourceUnavailableError(f"Schema file not found: {p}")
        try:
            return p.read_text(encoding="utf-8"), str(p)
        except (OSError, UnicodeDecodeError) as exc:
            raise ResourceUnavailableError(f"Schema file unreadable: {p}: {exc}") from exc

    packaged = _packaged("schemas", SCHEMA_FILENAME)
    try:
        if packaged.is_file():
            return packaged.read_text(encoding="utf-8"), f"package:vata_sentinel/data/schemas/{SCHEMA_FILENAME}"
    except (OSError, UnicodeDecodeError) as exc:
        raise ResourceUnavailableError(f"Packaged report schema unreadable: {exc}") from exc

    fallback = _source_tree_root() / "schemas" / SCHEMA_FILENAME
    if fallback.is_file():
        return fallback.read_text(encoding="utf-8"), str(fallback)
    raise ResourceUnavailableError(
        f"Report schema {SCHEMA_FILENAME} is missing from the installed vata_sentinel package."
    )


def find_demo_dir() -> Path:
    """Return the bundled synthetic incident directory from installed package data."""
    packaged = _packaged("examples", "synthetic_incident")
    try:
        if packaged.is_dir() and packaged.joinpath(DEMO_MANIFEST_FILENAME).is_file():
            return _materialize_dir(packaged)
    except OSError:
        pass
    fallback = _source_tree_root() / "examples" / "synthetic_incident"
    if (fallback / DEMO_MANIFEST_FILENAME).is_file():
        return fallback
    raise ResourceUnavailableError(
        "Bundled demo dataset (examples/synthetic_incident) is missing from the installed vata_sentinel package."
    )
