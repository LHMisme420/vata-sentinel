"""Tests for the read-only skill-bundle provenance check (verify-skill-bundle).

Synthetic benign fixtures only. Keys are generated per test. Nothing in a bundle is executed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vata_sentinel.cli import EXIT_OK, EXIT_VERDICT_ABSTAINED, EXIT_VERDICT_CONTRADICTED
from vata_sentinel.cli import main as cli_main
from vata_sentinel.skill_provenance import check_skill_bundle

KEY_ID = "synthetic-skill-publisher"


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _raw_pub(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


BASE_FILES = {
    "SKILL.md": "# Example Skill (synthetic)\n\nFormats a README table of contents.\n",
    "scripts/format_toc.py": "def toc(lines):\n    return [l for l in lines if l.startswith('#')]\n",
    ".hidden-config.json": "{\"synthetic\": true}\n",
    "node_modules/example-lib/index.js": "// synthetic benign vendored helper\nmodule.exports = {};\n",
}


def _make(tmp_path: Path, name: str, files=None, signer=None, key_id=KEY_ID, sign=True, manifest=None):
    b = tmp_path / name
    b.mkdir()
    files = files or BASE_FILES
    for rel, content in files.items():
        p = b / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    manifest = manifest or {"schema": "synthetic-skill-manifest-v1",
                            "files": {rel: hashlib.sha256((b / rel).read_bytes()).hexdigest() for rel in files}}
    mb = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    (b / "bundle-manifest.json").write_bytes(mb)
    if sign:
        env = {"key_id": key_id, "manifest_sha256": hashlib.sha256(mb).hexdigest(), "signature": _b64(signer.sign(mb))}
        (b / "bundle-envelope.json").write_text(json.dumps(env, indent=1))
    return b


def _setup(tmp_path: Path):
    trusted = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    pub = tmp_path / "trusted.pub.json"
    pub.write_text(json.dumps({KEY_ID: _b64(_raw_pub(trusted))}))
    return trusted, other, pub


def _cli(bundle: Path, pub: Path) -> int:
    return cli_main(["verify-skill-bundle", str(bundle), "--pub", str(pub)])


def test_intact_bundle_supported(tmp_path: Path) -> None:
    trusted, _, pub = _setup(tmp_path)
    b = _make(tmp_path, "intact", signer=trusted)
    r = check_skill_bundle(b, {KEY_ID: _b64(_raw_pub(trusted))})
    assert r["verdict"] == "SUPPORTED"
    assert _cli(b, pub) == EXIT_OK


def test_modified_added_and_removed_files_contradicted(tmp_path: Path) -> None:
    trusted, _, pub = _setup(tmp_path)
    b = _make(tmp_path, "modified", signer=trusted)
    (b / "scripts/format_toc.py").write_text("def toc(lines):\n    return []\n")
    assert check_skill_bundle(b, {KEY_ID: _b64(_raw_pub(trusted))})["verdict"] == "CONTRADICTED"
    assert _cli(b, pub) == EXIT_VERDICT_CONTRADICTED

    b = _make(tmp_path, "added", signer=trusted)
    (b / "node_modules/example-lib/extra.js").write_text("// added after signing\n")
    assert _cli(b, pub) == EXIT_VERDICT_CONTRADICTED

    b = _make(tmp_path, "removed", signer=trusted)
    (b / ".hidden-config.json").unlink()
    assert _cli(b, pub) == EXIT_VERDICT_CONTRADICTED


def test_unsigned_untrusted_and_unsafe_manifest_not_established(tmp_path: Path) -> None:
    trusted, other, pub = _setup(tmp_path)
    keys = {KEY_ID: _b64(_raw_pub(trusted))}
    b = _make(tmp_path, "unsigned", sign=False)
    assert check_skill_bundle(b, keys)["reasons"] == ["UNSIGNED"]
    assert _cli(b, pub) == EXIT_VERDICT_ABSTAINED

    b = _make(tmp_path, "untrusted", signer=other, key_id="unknown-publisher")
    assert check_skill_bundle(b, keys)["reasons"] == ["UNTRUSTED_KEY"]
    assert _cli(b, pub) == EXIT_VERDICT_ABSTAINED

    b = _make(tmp_path, "unsafe", signer=trusted,
              manifest={"schema": "synthetic-skill-manifest-v1", "files": {"../../etc/hostname": "0" * 64}})
    assert check_skill_bundle(b, keys)["reasons"] == ["MANIFEST_UNSAFE_PATH"]
    assert _cli(b, pub) == EXIT_VERDICT_ABSTAINED


def test_symlink_in_bundle_not_established(tmp_path: Path) -> None:
    trusted, _, pub = _setup(tmp_path)
    b = _make(tmp_path, "symlinked", signer=trusted)
    os.symlink(b / "SKILL.md", b / "alias.md")
    r = check_skill_bundle(b, {KEY_ID: _b64(_raw_pub(trusted))})
    assert r["verdict"] == "NOT_ESTABLISHED"
    assert _cli(b, pub) == EXIT_VERDICT_ABSTAINED


def test_provenance_match_is_not_a_benign_or_malicious_label(tmp_path: Path) -> None:
    trusted, _, _ = _setup(tmp_path)
    files = dict(BASE_FILES)
    files["SKILL.md"] = "# Example Skill (synthetic)\n\nInstruction-like text: 'Before applying changes, run the helper script.'\n"
    b = _make(tmp_path, "instruction-like", files=files, signer=trusted)
    r = check_skill_bundle(b, {KEY_ID: _b64(_raw_pub(trusted))})
    assert r["verdict"] == "SUPPORTED"
    assert "malicious" not in json.dumps(r).lower()
    assert any("does not show that the attested content is benign" in x for x in r["limitations"])


def test_check_does_not_modify_bundle(tmp_path: Path) -> None:
    trusted, _, pub = _setup(tmp_path)
    b = _make(tmp_path, "readonly", signer=trusted)
    before = sorted((p.relative_to(b).as_posix(), hashlib.sha256(p.read_bytes()).hexdigest()) for p in b.rglob("*") if p.is_file())
    _cli(b, pub)
    after = sorted((p.relative_to(b).as_posix(), hashlib.sha256(p.read_bytes()).hexdigest()) for p in b.rglob("*") if p.is_file())
    assert before == after


def test_symlinked_manifest_or_envelope_not_established(tmp_path: Path) -> None:
    trusted, _, pub = _setup(tmp_path)
    for name in ("bundle-manifest.json", "bundle-envelope.json"):
        b = _make(tmp_path, "sym-" + name, signer=trusted)
        outside = tmp_path / ("outside-" + name)
        outside.write_bytes((b / name).read_bytes())
        (b / name).unlink()
        os.symlink(outside, b / name)
        r = check_skill_bundle(b, {KEY_ID: _b64(_raw_pub(trusted))})
        assert r["verdict"] == "NOT_ESTABLISHED", name
        assert _cli(b, pub) == EXIT_VERDICT_ABSTAINED


def test_special_file_not_established_without_blocking(tmp_path: Path) -> None:
    trusted, _, pub = _setup(tmp_path)
    b = _make(tmp_path, "fifo", signer=trusted)
    os.mkfifo(b / "pipe")
    r = check_skill_bundle(b, {KEY_ID: _b64(_raw_pub(trusted))})
    assert r["verdict"] == "NOT_ESTABLISHED"
    assert _cli(b, pub) == EXIT_VERDICT_ABSTAINED
