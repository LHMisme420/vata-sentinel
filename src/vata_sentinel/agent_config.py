"""Offline, read-only integrity check for caller-specified agent config files.

Reuses the skills.sh Ed25519 pinning/signing model to record reviewed SHA-256
digests of agent configuration files (for example .claude/settings.json and
.mcp.json) and flag changed, added, or missing files.

Security guarantees:
- Offline and read-only during verification.
- Config file contents are never printed, stored, logged, or included in errors.
- Symlinks (on root, intermediate directories, target files, or record files),
  path traversal, and non-regular files (FIFOs, devices, sockets) are rejected.

Verdicts for claim agent_config_integrity_match:
  SUPPORTED        trusted signed record, passing review, and every file matches
                   with no changed, missing, or added files
  CONTRADICTED     trusted signed record and passing review, but one or more
                   files were changed, added, or removed
  NOT_ESTABLISHED  missing, unsigned, untrusted, invalid, malformed, or
                   non-passing record, profile mismatch, or unsafe/unreadable
                   paths or files
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from vata_sentinel.applicability import _id
from vata_sentinel.reporting.signing import canonical_json_bytes
from vata_sentinel.skill_provenance import safe_rel

SCHEMA = "vata-agent-config-record-v1"
CLAIM = "agent_config_integrity_match"
SIG_DOMAIN = b"vata-agent-config-record-v1\n"

MAX_FILES = 2000
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_RECORD_BYTES = 4 * 1024 * 1024

_SHA256 = re.compile(r"[0-9a-f]{64}")
_RECORD_KEYS = {
    "schema",
    "profile",
    "reviewed_files",
    "watched_dirs",
    "files",
    "review",
}
_REVIEW_KEYS = {"reviewer", "result", "reviewed_at", "basis", "note"}

LIMITATIONS = [
    "A match shows only that the checked config bytes equal the bytes in the signed review record.",
    "It does not show that the reviewed configuration is safe or free of risky permissions.",
    "Config file contents are never stored, printed, or logged by this check.",
    "Verification checks files on disk at verification time and does not prove runtime state.",
]


class AgentConfigError(ValueError):
    """Input, safety, or record error with a stable machine-readable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text):
        raise ValueError("bad base64")
    t = text.rstrip("=")
    return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))


def _norm_rel(path: str, *, code: str = "UNSAFE_CONFIG_PATH") -> str:
    if not isinstance(path, str):
        raise AgentConfigError(code)
    cleaned = path.strip()
    if not safe_rel(cleaned):
        raise AgentConfigError(code)
    return cleaned


def _check_root(root: Path) -> Path:
    try:
        st = root.lstat()
    except OSError:
        raise AgentConfigError("CONFIG_ROOT_UNREADABLE") from None
    if stat.S_ISLNK(st.st_mode):
        raise AgentConfigError("SYMLINK_CONFIG_ROOT")
    if not stat.S_ISDIR(st.st_mode):
        raise AgentConfigError("CONFIG_ROOT_UNREADABLE")
    return root


def _check_intermediate_dirs(root: Path, rel: str) -> Path:
    """Verify no path component from root down to parent of rel is a symlink."""
    cur = root
    parts = rel.split("/")
    for part in parts[:-1]:
        cur = cur / part
        try:
            st = cur.lstat()
        except FileNotFoundError:
            return root / rel
        except OSError:
            raise AgentConfigError("CONFIG_PATH_UNREADABLE", rel) from None
        if stat.S_ISLNK(st.st_mode):
            raise AgentConfigError("SYMLINK_IN_CONFIG_PATH", rel)
        if not stat.S_ISDIR(st.st_mode):
            raise AgentConfigError("CONFIG_PATH_NOT_DIRECTORY", rel)
    return cur / parts[-1]


def _hash_regular_file(path: Path, rel: str, total_so_far: int) -> tuple[str, int]:
    """Stream-hash a regular file without following symlinks or blocking on FIFOs.

    File bytes are only fed into SHA-256 and never retained or logged.
    """
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise
    except OSError:
        raise AgentConfigError("CONFIG_FILE_UNREADABLE", rel) from None
    if stat.S_ISLNK(st.st_mode):
        raise AgentConfigError("SYMLINK_IN_CONFIG_PATH", rel)
    if not stat.S_ISREG(st.st_mode):
        raise AgentConfigError("SPECIAL_FILE_IN_CONFIG_PATH", rel)

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        raise AgentConfigError("CONFIG_FILE_UNREADABLE", rel) from None

    h = hashlib.sha256()
    size = 0
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise AgentConfigError("SPECIAL_FILE_IN_CONFIG_PATH", rel)
        for chunk in iter(lambda: f.read(65536), b""):
            size += len(chunk)
            if size > MAX_FILE_BYTES or total_so_far + size > MAX_TOTAL_BYTES:
                raise AgentConfigError("CONFIG_TOO_LARGE", rel)
            h.update(chunk)
        after = os.fstat(f.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise AgentConfigError("CONFIG_FILE_CHANGED_DURING_READ", rel)
    return h.hexdigest(), total_so_far + size


def _scan_watched_dir(root: Path, rel_dir: str, out: dict[str, str], total: int) -> int:
    target_dir = _check_intermediate_dirs(root, rel_dir)
    try:
        st = target_dir.lstat()
    except FileNotFoundError:
        return total
    except OSError:
        raise AgentConfigError("CONFIG_DIR_UNREADABLE", rel_dir) from None
    if stat.S_ISLNK(st.st_mode):
        raise AgentConfigError("SYMLINK_IN_CONFIG_PATH", rel_dir)
    if not stat.S_ISDIR(st.st_mode):
        raise AgentConfigError("CONFIG_PATH_NOT_DIRECTORY", rel_dir)

    def onerror(_exc: OSError) -> None:
        raise AgentConfigError("CONFIG_DIR_UNREADABLE", rel_dir)

    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False, onerror=onerror):
        for d in sorted(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                rel_d = full_d.relative_to(root).as_posix()
                raise AgentConfigError("SYMLINK_IN_CONFIG_PATH", rel_d)
        for fn in sorted(filenames):
            full_f = Path(dirpath) / fn
            rel_f = full_f.relative_to(root).as_posix()
            if not safe_rel(rel_f):
                raise AgentConfigError("UNSAFE_CONFIG_PATH")
            if rel_f in out:
                continue
            digest, total = _hash_regular_file(full_f, rel_f, total)
            out[rel_f] = digest
            if len(out) > MAX_FILES:
                raise AgentConfigError("CONFIG_TOO_LARGE", "too many files")
    return total


def snapshot_agent_configs(
    root: Path,
    files: Iterable[str],
    dirs: Iterable[str] = (),
    *,
    allow_missing: bool = False,
) -> tuple[list[str], list[str], dict[str, str]]:
    """Hash caller-specified config files and watched directories safely."""
    _check_root(root)
    rel_files = sorted({_norm_rel(f) for f in files})
    rel_dirs = sorted({_norm_rel(d) for d in dirs})
    if not rel_files and not rel_dirs:
        raise AgentConfigError("NO_CONFIG_TARGETS", "specify at least one --file or --dir")

    hashed: dict[str, str] = {}
    total = 0
    for rel in rel_files:
        p = _check_intermediate_dirs(root, rel)
        try:
            digest, total = _hash_regular_file(p, rel, total)
        except FileNotFoundError:
            if allow_missing:
                continue
            raise AgentConfigError("CONFIG_FILE_MISSING", rel) from None
        hashed[rel] = digest
        if len(hashed) > MAX_FILES:
            raise AgentConfigError("CONFIG_TOO_LARGE", "too many files")

    for rel_dir in rel_dirs:
        total = _scan_watched_dir(root, rel_dir, hashed, total)

    return rel_files, rel_dirs, dict(sorted(hashed.items()))


def build_config_record(
    root: Path,
    *,
    profile: str,
    files: Iterable[str],
    dirs: Iterable[str] = (),
    reviewer: str,
    result: str = "pass",
    reviewed_at: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Build an unsigned agent-config integrity record containing digests only."""
    if not _id(profile):
        raise AgentConfigError("INVALID_PROFILE")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise AgentConfigError("REVIEWER_REQUIRED")
    if result not in ("pass", "warn", "fail"):
        raise AgentConfigError("INVALID_REVIEW_RESULT")
    if not isinstance(note, str):
        raise AgentConfigError("INVALID_NOTE")

    rel_files, rel_dirs, digests = snapshot_agent_configs(root, files, dirs, allow_missing=False)
    if not digests:
        raise AgentConfigError("NO_CONFIG_FILES_FOUND")

    record = {
        "schema": SCHEMA,
        "profile": profile,
        "reviewed_files": rel_files,
        "watched_dirs": rel_dirs,
        "files": digests,
        "review": {
            "reviewer": reviewer.strip(),
            "result": result,
            "reviewed_at": reviewed_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "basis": "operator-attested",
            "note": note,
        },
    }
    _validate_record(record)
    return record


def _validate_record(r: Any) -> None:
    def bad(code: str = "RECORD_MALFORMED") -> None:
        raise AgentConfigError(code)

    if not isinstance(r, dict) or r.get("schema") != SCHEMA or set(r) != _RECORD_KEYS:
        bad()
    if not _id(r["profile"]):
        bad("INVALID_PROFILE")
    for list_key in ("reviewed_files", "watched_dirs"):
        vals = r[list_key]
        if not isinstance(vals, list) or len(vals) > MAX_FILES:
            bad()
        if not all(isinstance(v, str) and safe_rel(v) for v in vals):
            bad("RECORD_UNSAFE_PATH")
        if vals != sorted(set(vals)):
            bad()
    files = r["files"]
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        bad()
    for k, v in files.items():
        if not isinstance(k, str) or not safe_rel(k):
            bad("RECORD_UNSAFE_PATH")
        if not isinstance(v, str) or not _SHA256.fullmatch(v):
            bad()
    review = r["review"]
    if not isinstance(review, dict) or set(review) != _REVIEW_KEYS or not all(isinstance(v, str) for v in review.values()):
        bad()
    if not review["reviewer"].strip() or review["basis"] != "operator-attested":
        bad()
    if review["result"] not in ("pass", "warn", "fail"):
        bad()


def sign_config_record(record: dict[str, Any], private_key_b64: str, key_id: str) -> dict[str, Any]:
    """Sign an agent-config record using the domain-separated Ed25519 envelope."""
    _validate_record(record)
    if not isinstance(key_id, str) or not key_id.strip():
        raise AgentConfigError("KEY_ID_REQUIRED")
    try:
        sk = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64.strip()))
    except ValueError:
        raise AgentConfigError("INVALID_SIGNING_KEY") from None
    sig = sk.sign(SIG_DOMAIN + canonical_json_bytes(record))
    return {"record": record, "signature": {"alg": "ed25519", "key_id": key_id, "sig": _b64e(sig)}}


def _load_strict(path: Path) -> Any:
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > MAX_RECORD_BYTES:
        raise AgentConfigError("RECORD_UNREADABLE")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    def reject(_val: str) -> Any:
        raise ValueError("non-finite")

    return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)


def load_trusted_config_record(path: Path | None, trusted_keys: dict[str, str]) -> tuple[dict[str, Any], str]:
    if path is None or not os.path.lexists(path):
        raise AgentConfigError("CONFIG_RECORD_MISSING")
    try:
        doc = _load_strict(path)
    except AgentConfigError:
        raise
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        raise AgentConfigError("RECORD_MALFORMED") from None

    if not isinstance(doc, dict):
        raise AgentConfigError("RECORD_MALFORMED")
    if "record" not in doc or doc.get("signature") is None:
        raise AgentConfigError("UNSIGNED")
    sig = doc["signature"]
    if set(doc) != {"record", "signature"} or not isinstance(sig, dict) or set(sig) != {"alg", "key_id", "sig"}:
        raise AgentConfigError("SIGNATURE_MALFORMED")
    if sig["alg"] != "ed25519" or not isinstance(sig["key_id"], str):
        raise AgentConfigError("SIGNATURE_MALFORMED")
    key_id = sig["key_id"]
    if key_id not in trusted_keys:
        raise AgentConfigError("UNTRUSTED_KEY")
    try:
        pub = Ed25519PublicKey.from_public_bytes(_b64d(trusted_keys[key_id]))
        pub.verify(_b64d(sig["sig"]), SIG_DOMAIN + canonical_json_bytes(doc["record"]))
    except InvalidSignature:
        raise AgentConfigError("SIGNATURE_INVALID") from None
    except (ValueError, TypeError):
        raise AgentConfigError("SIGNATURE_MALFORMED") from None

    _validate_record(doc["record"])
    return doc["record"], key_id


def verify_agent_config(
    root: Path,
    record_path: Path | None,
    trusted_keys: dict[str, str],
    *,
    expected_profile: str | None = None,
    extra_files: Iterable[str] = (),
) -> dict[str, Any]:
    """Offline, read-only integrity check of agent config files against a signed record."""
    res: dict[str, Any] = {
        "schema": "vata-agent-config-check-v1",
        "claim": CLAIM,
        "limitations": LIMITATIONS,
    }

    def done(verdict: str, *reasons: str) -> dict[str, Any]:
        res["verdict"] = verdict
        res["reasons"] = list(reasons)
        return res

    if expected_profile is not None and not _id(expected_profile):
        return done("NOT_ESTABLISHED", "INVALID_EXPECTED_PROFILE")

    try:
        record, key_id = load_trusted_config_record(record_path, trusted_keys)
    except AgentConfigError as exc:
        return done("NOT_ESTABLISHED", exc.code)

    res["record"] = {
        "key_id": key_id,
        "profile": record["profile"],
        "file_count": len(record["files"]),
        "watched_dirs": record["watched_dirs"],
        "review": record["review"],
    }

    if expected_profile is not None and record["profile"] != expected_profile:
        return done("NOT_ESTABLISHED", "PROFILE_MISMATCH")
    if record["review"]["result"] != "pass":
        return done("NOT_ESTABLISHED", "REVIEW_NOT_PASSING")

    expected = record["files"]
    candidate_files = sorted(set(expected.keys()) | set(extra_files))
    try:
        _, _, actual = snapshot_agent_configs(
            root,
            candidate_files,
            record["watched_dirs"],
            allow_missing=True,
        )
    except AgentConfigError as exc:
        return done("NOT_ESTABLISHED", exc.code)

    changed = sorted(k for k in expected if k in actual and actual[k] != expected[k])
    missing = sorted(k for k in expected if k not in actual)
    added = sorted(k for k in actual if k not in expected)
    res["diff"] = {"changed": changed, "missing": missing, "added": added}

    if changed or missing or added:
        return done("CONTRADICTED", "CONFIG_DIFFERS_FROM_SIGNED_RECORD")
    return done("SUPPORTED", "TRUSTED_SIGNATURE_AND_ALL_CONFIGS_MATCH")
