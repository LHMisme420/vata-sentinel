"""Offline patched-claim verification for npm and PyPI packages (SPEC.md).

Evaluates four explicit stages against an operator-supplied evidence bundle
and advisory fix definition, never executing, importing, or building package code:
  C1  Artifact identity (retained archive digest or per-file comparison against
      a verified distribution)
  C2  Artifact-to-commit mapping (E2 full file comparison via read-only git
      plumbing; E3 weak claims always stay UNKNOWN; E1 Sigstore/PEP 740/npm
      provenance verification is NOT implemented and yields UNKNOWN honestly)
  C3  Fix inclusion in source (git ancestry AND fixed blob SHA-256)
  C4  Fix inclusion in shipped artifact (fixed blob SHA-256 inside the
      verified distribution)

Detailed verdicts:
  PATCHED_SUPPORTED     (PR #12 mapping: SUPPORTED,       exit 0)
  PATCHED_CONTRADICTED  (PR #12 mapping: CONTRADICTED,    exit 5)
  UNKNOWN               (PR #12 mapping: NOT_ESTABLISHED, exit 4)

Contradiction in any stage dominates UNKNOWN in other stages.
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vata_sentinel.applicability import _id, _time
from vata_sentinel.artifact_verdict import _registry, file_sha256
from vata_sentinel.reporting.signing import canonical_json_bytes, sign_report, verify_signed_report
from vata_sentinel.skill_provenance import safe_rel

EVIDENCE_SCHEMA = "vata-patched-evidence-v1"
ADVISORY_SCHEMA = "vata-advisory-fix-v1"
CHECK_SCHEMA = "vata-patched-check-v1"
VERDICT_SCHEMA = "vata-patched-verdict-v1"
VERDICT_CHECK_SCHEMA = "vata-patched-verdict-check-v1"

PATCHED_VERDICTS = ("PATCHED_SUPPORTED", "PATCHED_CONTRADICTED", "UNKNOWN")
PR12_MAP = {
    "PATCHED_SUPPORTED": "SUPPORTED",
    "PATCHED_CONTRADICTED": "CONTRADICTED",
    "UNKNOWN": "NOT_ESTABLISHED",
}
EVIDENCE_CLASSES = ("E1", "E2", "E3", "NONE")

VERDICT_BODY_FIELDS = {
    "schema",
    "artifact_sha256",
    "artifact_digest_original",
    "source_registry",
    "claim",
    "advisory_id",
    "evidence_sha256",
    "advisory_sha256",
    "patched_verdict",
    "pr12_verdict",
    "source_repo",
    "source_commit",
    "fix_commit",
    "evidence_class",
    "artifact_verdict_sha256",
    "issued_at",
    "valid_until",
}
VERDICT_SIGNED_FIELDS = VERDICT_BODY_FIELDS | {"report_sha256", "operator_signature"}

_SHA256 = re.compile(r"[0-9a-f]{64}")
_SHA1 = re.compile(r"[0-9a-f]{40}")
_SRI_SHA512 = re.compile(r"sha512-[A-Za-z0-9+/]+={0,2}")
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 5000
MAX_MEMBER_BYTES = 16 * 1024 * 1024
MAX_TOTAL_ARCHIVE_BYTES = 64 * 1024 * 1024


def read_strict_json(path: Path) -> Any:
    """Load JSON strictly: regular non-symlink file, no duplicate keys, no NaN/Infinity."""
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_BYTES:
        raise ValueError(f"Unreadable or unsafe JSON file: {path}")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                raise ValueError(f"Duplicate JSON key: {k}")
            out[k] = v
        return out

    def reject(_val: str) -> Any:
        raise ValueError("Non-finite JSON number")

    return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)


def _file_sha512_sri(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Expected regular file")
        h = hashlib.sha512()
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return "sha512-" + base64.b64encode(h.digest()).decode("ascii")


def _resolve_evidence_path(base_dir: Path, raw_path: str | None) -> Path | None:
    if raw_path is None:
        return None
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise ValueError("Invalid path in evidence bundle")
    p = Path(raw_path)
    return p if p.is_absolute() else (base_dir / p)


def _read_archive_members(archive_path: Path, ecosystem: str) -> tuple[dict[str, str], dict[str, bytes]]:
    """Read regular file members of a .tgz/.tar.gz or .whl/.zip in memory only.

    Returns (rel_path -> sha256_hex, special_metadata_bytes) where special_metadata_bytes
    holds any .dist-info/RECORD bytes for wheels. Never writes to disk.
    """
    name = archive_path.name.lower()
    files: dict[str, str] = {}
    meta: dict[str, bytes] = {}
    total = 0

    if name.endswith((".tgz", ".tar.gz", ".tar")):
        with tarfile.open(archive_path, mode="r:*") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("Archive has too many members")
            for m in members:
                if m.isdir():
                    continue
                if m.issym() or m.islnk() or not m.isfile():
                    raise ValueError(f"Unsupported archive member type: {m.name}")
                if m.size < 0 or m.size > MAX_MEMBER_BYTES or total + m.size > MAX_TOTAL_ARCHIVE_BYTES:
                    raise ValueError(f"Archive member too large: {m.name}")
                rel = m.name.lstrip("./")
                if ecosystem == "npm" and rel.startswith("package/"):
                    rel = rel[len("package/"):]
                if not safe_rel(rel):
                    raise ValueError(f"Unsafe archive member path: {m.name}")
                f = tf.extractfile(m)
                if f is None:
                    raise ValueError(f"Unreadable archive member: {m.name}")
                data = f.read()
                total += len(data)
                files[rel] = hashlib.sha256(data).hexdigest()
        return files, meta

    if name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("Archive has too many members")
            for info in infos:
                if info.is_dir():
                    continue
                # Reject symlinks stored in zip external_attr
                if stat.S_ISLNK((info.external_attr >> 16) & 0o170000):
                    raise ValueError(f"Symlink in zip archive: {info.filename}")
                if info.file_size < 0 or info.file_size > MAX_MEMBER_BYTES or total + info.file_size > MAX_TOTAL_ARCHIVE_BYTES:
                    raise ValueError(f"Archive member too large: {info.filename}")
                rel = info.filename
                if not safe_rel(rel):
                    raise ValueError(f"Unsafe zip member path: {rel}")
                data = zf.read(info)
                total += len(data)
                files[rel] = hashlib.sha256(data).hexdigest()
                if rel.endswith(".dist-info/RECORD"):
                    meta["RECORD"] = data
        return files, meta

    # Single regular file artifact fallback
    digest = file_sha256(archive_path)
    return {archive_path.name: digest}, meta


def _parse_wheel_record(record_bytes: bytes) -> dict[str, str | None]:
    """Parse a wheel .dist-info/RECORD into rel_path -> sha256_hex (or None if unhashed)."""
    out: dict[str, str | None] = {}
    reader = csv.reader(io.StringIO(record_bytes.decode("utf-8")))
    for row in reader:
        if not row:
            continue
        rel = row[0]
        if not safe_rel(rel):
            raise ValueError(f"Unsafe path in wheel RECORD: {rel}")
        digest_spec = row[1] if len(row) > 1 else ""
        if not digest_spec:
            out[rel] = None
        elif digest_spec.startswith("sha256="):
            b64 = digest_spec[len("sha256="):]
            raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
            out[rel] = raw.hex()
        else:
            raise ValueError(f"Unsupported hash algorithm in wheel RECORD: {digest_spec}")
    return out


def _scan_installed_tree(installed_dir: Path) -> tuple[dict[str, str], list[str]]:
    """Hash all regular files in an installed tree; skip __pycache__/*.pyc and report unchecked."""
    st = installed_dir.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("Installed path must be a non-symlink directory")
    files: dict[str, str] = {}
    unchecked: list[str] = []
    for dirpath, dirnames, filenames in os.walk(installed_dir, followlinks=False):
        for d in list(dirnames):
            full_d = Path(dirpath) / d
            if full_d.is_symlink():
                raise ValueError(f"Symlink directory in installed tree: {d}")
            if d == "__pycache__":
                rel_d = full_d.relative_to(installed_dir).as_posix()
                unchecked.append(f"{rel_d}/")
                dirnames.remove(d)
        for fn in filenames:
            full_f = Path(dirpath) / fn
            rel = full_f.relative_to(installed_dir).as_posix()
            if not safe_rel(rel):
                raise ValueError(f"Unsafe path in installed tree: {rel}")
            if fn.endswith((".pyc", ".pyo")):
                unchecked.append(rel)
                continue
            files[rel] = file_sha256(full_f)
    return files, sorted(unchecked)


def _git_run(repo_path: Path, args: list[str], *, text: bool = True) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=text,
        timeout=30,
        check=False,
    )


def _git_commit_exists(repo_path: Path, commit: str) -> bool:
    if not _SHA1.fullmatch(commit):
        return False
    proc = _git_run(repo_path, ["rev-parse", "--verify", f"{commit}^{{commit}}"])
    return proc.returncode == 0 and proc.stdout.strip() == commit


def _git_is_ancestor(repo_path: Path, ancestor: str, descendant: str) -> bool:
    proc = _git_run(repo_path, ["merge-base", "--is-ancestor", ancestor, descendant])
    return proc.returncode == 0


def _git_blob_sha256(repo_path: Path, commit: str, rel_path: str) -> str | None:
    if not safe_rel(rel_path):
        return None
    proc = _git_run(repo_path, ["cat-file", "blob", f"{commit}:{rel_path}"], text=False)
    if proc.returncode != 0:
        return None
    return hashlib.sha256(proc.stdout).hexdigest()


def _git_tree_files_sha256(repo_path: Path, commit: str, subdir: str = "") -> dict[str, str]:
    """Return rel_path -> sha256_hex for all regular blobs in commit (optionally under subdir)."""
    prefix = subdir.strip("/")
    if prefix and not safe_rel(prefix):
        raise ValueError("Unsafe source_subdir")
    ls_args = ["ls-tree", "-r", "-z", commit]
    if prefix:
        ls_args.append(prefix)
    proc = _git_run(repo_path, ls_args, text=False)
    if proc.returncode != 0:
        raise ValueError("Unable to list git tree")
    out: dict[str, str] = {}
    for entry in proc.stdout.split(b"\x00"):
        if not entry:
            continue
        meta_part, path_part = entry.split(b"\t", 1)
        mode, obj_type, oid = meta_part.decode("ascii").split(" ")
        if obj_type != "blob" or mode not in ("100644", "100755"):
            continue
        full_rel = path_part.decode("utf-8")
        rel = full_rel[len(prefix) + 1:] if prefix and full_rel.startswith(prefix + "/") else full_rel
        if not safe_rel(rel):
            continue
        blob_proc = _git_run(repo_path, ["cat-file", "blob", oid], text=False)
        if blob_proc.returncode != 0:
            raise ValueError(f"Unable to read git blob {oid}")
        out[rel] = hashlib.sha256(blob_proc.stdout).hexdigest()
    return out


def _validate_advisory(adv: Any) -> dict[str, Any]:
    if not isinstance(adv, dict) or adv.get("schema") != ADVISORY_SCHEMA:
        raise ValueError("Invalid advisory schema")
    for k in ("advisory_id", "ecosystem", "package", "expected_repo", "fix_commit", "fix_files"):
        if k not in adv:
            raise ValueError(f"Advisory missing field: {k}")
    if not _id(adv["advisory_id"]) or adv["ecosystem"] not in ("npm", "pypi"):
        raise ValueError("Invalid advisory_id or ecosystem")
    if not isinstance(adv["package"], str) or not adv["package"].strip():
        raise ValueError("Invalid advisory package")
    if not _registry(adv["expected_repo"]):
        raise ValueError("Invalid advisory expected_repo URL")
    if not isinstance(adv["fix_commit"], str) or not _SHA1.fullmatch(adv["fix_commit"]):
        raise ValueError("Invalid advisory fix_commit")
    fix_files = adv["fix_files"]
    if not isinstance(fix_files, list) or not fix_files:
        raise ValueError("Advisory fix_files must be a non-empty list")
    for item in fix_files:
        if not isinstance(item, dict):
            raise ValueError("Invalid fix_files entry")
        if not safe_rel(str(item.get("source_path", ""))):
            raise ValueError("Unsafe source_path in advisory")
        if not _SHA256.fullmatch(str(item.get("fixed_sha256", ""))):
            raise ValueError("Invalid fixed_sha256 in advisory")
        if "vulnerable_sha256" in item and item["vulnerable_sha256"] is not None:
            if not _SHA256.fullmatch(str(item["vulnerable_sha256"])):
                raise ValueError("Invalid vulnerable_sha256 in advisory")
        if "artifact_path" in item and item["artifact_path"] is not None:
            if not safe_rel(str(item["artifact_path"])):
                raise ValueError("Unsafe artifact_path in advisory")
        for opt_hash in ("artifact_fixed_sha256", "artifact_vulnerable_sha256"):
            if opt_hash in item and item[opt_hash] is not None:
                if not _SHA256.fullmatch(str(item[opt_hash])):
                    raise ValueError(f"Invalid {opt_hash} in advisory")
    return adv


def _validate_evidence(ev: Any) -> dict[str, Any]:
    if not isinstance(ev, dict) or ev.get("schema") != EVIDENCE_SCHEMA:
        raise ValueError("Invalid evidence schema")
    art = ev.get("artifact")
    if not isinstance(art, dict):
        raise ValueError("Evidence missing artifact object")
    if art.get("ecosystem") not in ("npm", "pypi"):
        raise ValueError("Evidence artifact ecosystem must be npm or pypi")
    if not _registry(art.get("registry")):
        raise ValueError("Evidence artifact registry must be a clean HTTPS URL")
    if not isinstance(art.get("package"), str) or not art["package"].strip():
        raise ValueError("Evidence artifact package required")
    if not isinstance(art.get("version"), str) or not art["version"].strip():
        raise ValueError("Evidence artifact version required")
    return ev


def evaluate_patched_claim(
    evidence_path: Path,
    advisory_path: Path,
    *,
    expected_registry: str,
    expected_repo: str,
    min_evidence: str = "E2",
) -> dict[str, Any]:
    """Offline evaluation of C1..C4 and final patched verdict."""
    if not _registry(expected_registry):
        raise ValueError("Invalid expected_registry URL")
    if not _registry(expected_repo):
        raise ValueError("Invalid expected_repo URL")
    if min_evidence not in ("E1", "E2"):
        raise ValueError("min_evidence must be E1 or E2")

    ev = _validate_evidence(read_strict_json(evidence_path))
    adv = _validate_advisory(read_strict_json(advisory_path))
    base_dir = evidence_path.parent
    evidence_sha256 = hashlib.sha256(canonical_json_bytes(ev)).hexdigest()
    advisory_sha256 = hashlib.sha256(canonical_json_bytes(adv)).hexdigest()

    art = ev["artifact"]
    ecosystem = art["ecosystem"]
    source = ev.get("source") if isinstance(ev.get("source"), dict) else {}
    limitations: list[str] = [
        "Offline evaluation over saved evidence; does not prove production runtime matches disk.",
        "No package build or code execution is performed (SPEC D4).",
    ]

    # Collect fix-manifest artifact paths for D6 distinction
    source_subdir = str(source.get("source_subdir") or "").strip("/")
    fix_artifact_paths: set[str] = set()
    for ff in adv["fix_files"]:
        ap = ff.get("artifact_path")
        if not ap:
            sp = ff["source_path"]
            ap = sp[len(source_subdir) + 1:] if source_subdir and sp.startswith(source_subdir + "/") else sp
        fix_artifact_paths.add(ap)

    # ---------------- C1: Artifact identity ----------------
    c1: dict[str, Any] = {
        "state": "UNKNOWN",
        "identity_kind": "UNVERIFIED",
        "artifact_sha256": None,
        "artifact_digest_original": None,
        "reasons": [],
        "unchecked": [],
    }
    shipped_files: dict[str, str] | None = None
    archive_path = _resolve_evidence_path(base_dir, ev.get("retained_archive"))
    installed_path = _resolve_evidence_path(base_dir, ev.get("installed_dir"))

    if art["registry"] != expected_registry:
        c1["state"] = "FAIL"
        c1["identity_kind"] = "MISMATCH"
        c1["reasons"].append("REGISTRY_MISMATCH")
    elif archive_path is not None and archive_path.exists():
        actual_sha256 = file_sha256(archive_path)
        c1["artifact_sha256"] = actual_sha256
        reg_sha256 = art.get("registry_sha256")
        reg_sri = art.get("registry_integrity")
        digest_ok = True
        if reg_sha256 is not None:
            if not isinstance(reg_sha256, str) or not _SHA256.fullmatch(reg_sha256):
                raise ValueError("Invalid registry_sha256 in evidence")
            if actual_sha256 != reg_sha256:
                digest_ok = False
                c1["reasons"].append("ARCHIVE_SHA256_MISMATCH")
        if reg_sri is not None:
            if not isinstance(reg_sri, str) or not _SRI_SHA512.fullmatch(reg_sri):
                raise ValueError("Invalid registry_integrity SRI in evidence")
            actual_sri = _file_sha512_sri(archive_path)
            c1["artifact_digest_original"] = actual_sri
            if actual_sri != reg_sri:
                digest_ok = False
                c1["reasons"].append("ARCHIVE_SRI_MISMATCH")
        elif reg_sha256 is not None:
            c1["artifact_digest_original"] = f"sha256:{actual_sha256}"

        if reg_sha256 is None and reg_sri is None:
            c1["state"] = "UNKNOWN"
            c1["identity_kind"] = "UNVERIFIED"
            c1["reasons"].append("REGISTRY_DIGEST_MISSING")
        elif not digest_ok:
            c1["state"] = "FAIL"
            c1["identity_kind"] = "MISMATCH"
        else:
            archive_files, archive_meta = _read_archive_members(archive_path, ecosystem)
            if installed_path is not None:
                # Per-file comparison of installed tree against the verified distribution
                installed_files, unchecked = _scan_installed_tree(installed_path)
                c1["unchecked"] = unchecked
                if ecosystem == "pypi" and "RECORD" in archive_meta:
                    record_map = _parse_wheel_record(archive_meta["RECORD"])
                    changed_files: list[str] = []
                    missing_files: list[str] = []
                    for rel, expected_digest in record_map.items():
                        if expected_digest is None:
                            c1["unchecked"].append(rel)
                            continue
                        if rel not in installed_files:
                            missing_files.append(rel)
                        elif installed_files[rel] != expected_digest:
                            changed_files.append(rel)
                    extra_files = sorted(
                        k for k in installed_files
                        if k not in record_map and not k.endswith(".dist-info/INSTALLER")
                        and not k.endswith(".dist-info/direct_url.json")
                    )
                    if changed_files or missing_files:
                        c1["state"] = "FAIL"
                        c1["identity_kind"] = "MISMATCH"
                        c1["reasons"].append("INSTALLED_FILES_DIFFER_FROM_VERIFIED_WHEEL_RECORD")
                        c1["diff"] = {"changed": sorted(changed_files), "missing": sorted(missing_files), "extra": extra_files}
                    elif extra_files:
                        c1["state"] = "UNKNOWN"
                        c1["identity_kind"] = "UNVERIFIED"
                        c1["reasons"].append("EXTRA_FILES_IN_INSTALLED_TREE")
                        c1["diff"] = {"changed": [], "missing": [], "extra": extra_files}
                    else:
                        c1["state"] = "PASS"
                        c1["identity_kind"] = "FILES_MATCH"
                        c1["reasons"].append("INSTALLED_TREE_MATCHES_VERIFIED_WHEEL_RECORD")
                    shipped_files = installed_files
                else:
                    changed_files = sorted(k for k in archive_files if k in installed_files and installed_files[k] != archive_files[k])
                    missing_files = sorted(k for k in archive_files if k not in installed_files)
                    extra_files = sorted(k for k in installed_files if k not in archive_files)
                    fix_touched = any(f in fix_artifact_paths for f in changed_files + missing_files)
                    if fix_touched:
                        c1["state"] = "FAIL"
                        c1["identity_kind"] = "MISMATCH"
                        c1["reasons"].append("INSTALLED_FIX_FILE_MODIFIED_OR_MISSING")
                        c1["diff"] = {"changed": changed_files, "missing": missing_files, "extra": extra_files}
                    elif changed_files or missing_files or extra_files:
                        c1["state"] = "UNKNOWN"
                        c1["identity_kind"] = "UNVERIFIED"
                        c1["reasons"].append("INSTALLED_TREE_DIFFERS_FROM_ARCHIVE")
                        c1["diff"] = {"changed": changed_files, "missing": missing_files, "extra": extra_files}
                    else:
                        c1["state"] = "PASS"
                        c1["identity_kind"] = "FILES_MATCH"
                        c1["reasons"].append("INSTALLED_TREE_MATCHES_VERIFIED_ARCHIVE")
                    shipped_files = installed_files
            else:
                c1["state"] = "PASS"
                c1["identity_kind"] = "ARCHIVE_MATCH"
                c1["reasons"].append("ARCHIVE_DIGEST_MATCHES_REGISTRY")
                shipped_files = archive_files
    else:
        c1["state"] = "UNKNOWN"
        c1["identity_kind"] = "UNVERIFIED"
        c1["reasons"].append("RETAINED_ARCHIVE_MISSING")

    # ---------------- C2: Artifact-to-commit mapping ----------------
    c2: dict[str, Any] = {
        "state": "UNKNOWN",
        "evidence_class": "NONE",
        "source_repo": source.get("repo_url"),
        "source_commit": source.get("candidate_commit"),
        "reasons": [],
    }
    has_provenance = bool(ev.get("provenance"))
    if has_provenance:
        c2["reasons"].append("E1_VERIFICATION_NOT_IMPLEMENTED")
        limitations.append("E1 cryptographic provenance/attestation verification (Sigstore/PEP 740/npm) is not implemented in this version.")

    source_repo_url = source.get("repo_url")
    candidate_commit = source.get("candidate_commit")
    repo_path = _resolve_evidence_path(base_dir, source.get("repo_path"))
    compare_files = source.get("compare_files", True)

    if source_repo_url is None:
        c2["state"] = "UNKNOWN"
        c2["evidence_class"] = "NONE"
        c2["reasons"].append("SOURCE_REPO_MISSING")
    elif source_repo_url != expected_repo:
        c2["state"] = "UNKNOWN"
        c2["evidence_class"] = "NONE"
        c2["reasons"].append("SOURCE_REPO_MISMATCH")
    elif min_evidence == "E1":
        c2["state"] = "UNKNOWN"
        c2["evidence_class"] = "NONE"
        if not has_provenance:
            c2["reasons"].append("E1_PROVENANCE_MISSING")
        elif "E1_VERIFICATION_NOT_IMPLEMENTED" not in c2["reasons"]:
            c2["reasons"].append("E1_VERIFICATION_NOT_IMPLEMENTED")
    elif not compare_files or repo_path is None or not candidate_commit:
        if ev.get("weak_claims"):
            c2["evidence_class"] = "E3"
            c2["reasons"].append("WEAK_CLAIM_ONLY")
        else:
            c2["reasons"].append("NO_SOURCE_COMMIT_EVIDENCE")
    elif shipped_files is None:
        c2["reasons"].append("ARTIFACT_FILES_UNAVAILABLE_FOR_E2")
    elif not repo_path.is_dir() or not _git_commit_exists(repo_path, str(candidate_commit)):
        c2["reasons"].append("SOURCE_COMMIT_NOT_FOUND_IN_LOCAL_REPO")
    else:
        tree_files = _git_tree_files_sha256(repo_path, str(candidate_commit), source_subdir)
        # Caller-listed ignore paths are still compared. An ignore list may not
        # hide a shipped file that differs from the candidate commit.
        comparable_shipped = {
            k: v for k, v in shipped_files.items()
            if not any(part.endswith(".dist-info") for part in k.split("/"))
        }
        mismatched = sorted(
            k for k, v in comparable_shipped.items()
            if k not in tree_files or tree_files[k] != v
        )
        if comparable_shipped and not mismatched:
            c2["state"] = "PASS"
            c2["evidence_class"] = "E2"
            c2["reasons"].append("ALL_SHIPPED_FILES_MATCH_SOURCE_COMMIT")
        else:
            c2["state"] = "UNKNOWN"
            c2["evidence_class"] = "E3" if ev.get("weak_claims") else "NONE"
            c2["reasons"].append("E2_FILE_COMPARISON_MISMATCH_OR_COMPILED_OUTPUT")
            c2["unmatched_file_count"] = len(mismatched)
            c2["unmatched_sample"] = mismatched[:10]

    # ---------------- C3: Fix in source ----------------
    c3: dict[str, Any] = {
        "state": "UNKNOWN",
        "fix_commit": adv["fix_commit"],
        "source_commit": candidate_commit,
        "reasons": [],
    }
    if adv["expected_repo"] != expected_repo:
        c3["reasons"].append("ADVISORY_REPO_MISMATCH")
    elif source_repo_url is None:
        c3["reasons"].append("SOURCE_REPO_MISSING")
    elif source_repo_url != expected_repo:
        c3["reasons"].append("SOURCE_REPO_MISMATCH")
    elif repo_path is None or not repo_path.is_dir() or not candidate_commit:
        c3["reasons"].append("SOURCE_REPO_OR_COMMIT_MISSING")
    elif not _git_commit_exists(repo_path, str(candidate_commit)) or not _git_commit_exists(repo_path, adv["fix_commit"]):
        c3["reasons"].append("COMMIT_NOT_FOUND_IN_LOCAL_REPO")
    else:
        is_anc = _git_is_ancestor(repo_path, adv["fix_commit"], str(candidate_commit))
        all_fixed_blobs = True
        reverted_or_vuln = False
        for ff in adv["fix_files"]:
            actual_blob = _git_blob_sha256(repo_path, str(candidate_commit), ff["source_path"])
            if actual_blob != ff["fixed_sha256"]:
                all_fixed_blobs = False
                if ff.get("vulnerable_sha256") and actual_blob == ff["vulnerable_sha256"]:
                    reverted_or_vuln = True
        if is_anc and all_fixed_blobs:
            c3["state"] = "PASS"
            c3["reasons"].append("FIX_ANCESTOR_AND_SOURCE_BLOBS_MATCH")
        elif is_anc and not all_fixed_blobs:
            c3["state"] = "FAIL"
            c3["reasons"].append("FIX_REVERTED_IN_SOURCE" if reverted_or_vuln else "FIX_MODIFIED_AFTER_FIX_COMMIT")
        elif not is_anc and all_fixed_blobs:
            c3["state"] = "UNKNOWN"
            c3["reasons"].append("FIX_NOT_ANCESTOR_UNREVIEWED_EQUIVALENCE")
        else:
            c3["state"] = "FAIL"
            c3["reasons"].append("FIX_MISSING_FROM_SOURCE")

    # ---------------- C4: Fix in shipped artifact ----------------
    c4: dict[str, Any] = {
        "state": "UNKNOWN",
        "reasons": [],
    }
    if shipped_files is None:
        c4["reasons"].append("ARTIFACT_FILES_UNAVAILABLE")
    else:
        c4_fail_reasons: list[str] = []
        for ff in adv["fix_files"]:
            ap = ff.get("artifact_path")
            if not ap:
                sp = ff["source_path"]
                ap = sp[len(source_subdir) + 1:] if source_subdir and sp.startswith(source_subdir + "/") else sp
            expected_fixed = ff.get("artifact_fixed_sha256") or ff["fixed_sha256"]
            expected_vuln = ff.get("artifact_vulnerable_sha256") or ff.get("vulnerable_sha256")
            if ap not in shipped_files:
                c4_fail_reasons.append(f"ARTIFACT_FIX_FILE_MISSING:{ap}")
            elif shipped_files[ap] != expected_fixed:
                if expected_vuln and shipped_files[ap] == expected_vuln:
                    c4_fail_reasons.append(f"ARTIFACT_SHIPS_VULNERABLE_BLOB:{ap}")
                else:
                    c4_fail_reasons.append(f"ARTIFACT_FIX_FILE_MISMATCH:{ap}")
        if c4_fail_reasons:
            c4["state"] = "FAIL"
            c4["reasons"].extend(c4_fail_reasons)
        else:
            c4["state"] = "PASS"
            c4["reasons"].append("ALL_ARTIFACT_FIX_FILES_MATCH")

    # ---------------- Final verdict combiner ----------------
    stages = (c1, c2, c3, c4)
    if any(s["state"] == "FAIL" for s in stages):
        patched_verdict = "PATCHED_CONTRADICTED"
    elif all(s["state"] == "PASS" for s in stages):
        patched_verdict = "PATCHED_SUPPORTED"
    else:
        patched_verdict = "UNKNOWN"

    return {
        "schema": CHECK_SCHEMA,
        "advisory_id": adv["advisory_id"],
        "package": art["package"],
        "version": art["version"],
        "ecosystem": ecosystem,
        "expected_registry": expected_registry,
        "expected_repo": expected_repo,
        "min_evidence": min_evidence,
        "patched_verdict": patched_verdict,
        "pr12_verdict": PR12_MAP[patched_verdict],
        "evidence_class": c2["evidence_class"],
        "evidence_sha256": evidence_sha256,
        "advisory_sha256": advisory_sha256,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "c1": c1,
        "c2": c2,
        "c3": c3,
        "c4": c4,
        "limitations": limitations,
    }


def sign_patched_verdict(
    check_result: dict[str, Any],
    *,
    claim: str,
    valid_until: str,
    private_key_b64: str,
    key_id: str,
    artifact_verdict_sha256: str | None = None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Sign a vata-patched-verdict-v1 record over an evaluated patched check."""
    if not isinstance(check_result, dict) or check_result.get("schema") != CHECK_SCHEMA:
        raise ValueError("Invalid patched check result")
    if not _id(claim):
        raise ValueError("Invalid claim identifier")
    if not key_id or not key_id.strip():
        raise ValueError("key_id required")
    if artifact_verdict_sha256 is not None and not _SHA256.fullmatch(artifact_verdict_sha256):
        raise ValueError("artifact_verdict_sha256 must be 64-char lowercase hex")
    issued = issued_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_issued, t_valid = _time(issued), _time(valid_until)
    if t_issued is None or t_valid is None or t_valid <= t_issued:
        raise ValueError("valid_until must be a valid ISO-8601 timestamp after issued_at")

    body = {
        "schema": VERDICT_SCHEMA,
        "artifact_sha256": check_result["c1"]["artifact_sha256"],
        "artifact_digest_original": check_result["c1"]["artifact_digest_original"],
        "source_registry": check_result["expected_registry"],
        "claim": claim,
        "advisory_id": check_result["advisory_id"],
        "evidence_sha256": check_result["evidence_sha256"],
        "advisory_sha256": check_result["advisory_sha256"],
        "patched_verdict": check_result["patched_verdict"],
        "pr12_verdict": check_result["pr12_verdict"],
        "source_repo": check_result["expected_repo"],
        "source_commit": check_result["c2"]["source_commit"],
        "fix_commit": check_result["c3"]["fix_commit"],
        "evidence_class": check_result["evidence_class"],
        "artifact_verdict_sha256": artifact_verdict_sha256,
        "issued_at": issued,
        "valid_until": valid_until,
    }
    return sign_report(body, private_key_b64, key_id)


def verify_patched_verdict(
    record: Any,
    *,
    expected_registry: str,
    expected_repo: str,
    expected_claim: str,
    expected_advisory: str,
    trusted_public_keys: dict[str, str],
    artifact_path: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed vata-patched-verdict-v1 record offline."""
    if not _registry(expected_registry) or not _registry(expected_repo):
        raise ValueError("Invalid expected registry or repo URL")
    if not _id(expected_claim) or not _id(expected_advisory):
        raise ValueError("Invalid expected claim or advisory id")

    def done(binding: str, patched: str | None, *reasons: str) -> dict[str, Any]:
        return {
            "schema": VERDICT_CHECK_SCHEMA,
            "binding_verdict": binding,
            "patched_verdict": patched,
            "pr12_verdict": PR12_MAP[patched] if patched in PR12_MAP else None,
            "reasons": list(reasons),
        }

    if not isinstance(record, dict) or set(record) != VERDICT_SIGNED_FIELDS or record.get("schema") != VERDICT_SCHEMA:
        return done("NOT_ESTABLISHED", None, "INVALID_RECORD_SCHEMA")
    if record.get("patched_verdict") not in PATCHED_VERDICTS:
        return done("NOT_ESTABLISHED", None, "INVALID_VERDICT")
    if record.get("pr12_verdict") != PR12_MAP[record["patched_verdict"]]:
        return done("NOT_ESTABLISHED", None, "INVALID_PR12_MAPPING")
    if record.get("evidence_class") not in EVIDENCE_CLASSES:
        return done("NOT_ESTABLISHED", None, "INVALID_EVIDENCE_CLASS")

    try:
        sig_check = verify_signed_report(record, trusted_public_keys)
    except (ValueError, TypeError, KeyError, OverflowError):
        return done("NOT_ESTABLISHED", None, "SIGNATURE_VERIFICATION_FAILED")
    if not sig_check.valid:
        return done("NOT_ESTABLISHED", None, "SIGNATURE_VERIFICATION_FAILED")

    t_issued, t_valid = _time(record.get("issued_at")), _time(record.get("valid_until"))
    if t_issued is None or t_valid is None or t_valid <= t_issued:
        return done("NOT_ESTABLISHED", None, "INVALID_VALIDITY_WINDOW")
    cur_now = now or datetime.now(timezone.utc)
    if cur_now >= t_valid:
        return done("NOT_ESTABLISHED", None, "VERDICT_EXPIRED")

    if record.get("source_registry") != expected_registry:
        return done("CONTRADICTED", None, "REGISTRY_MISMATCH")
    if record.get("source_repo") != expected_repo:
        return done("CONTRADICTED", None, "SOURCE_REPO_MISMATCH")
    if record.get("claim") != expected_claim:
        return done("NOT_ESTABLISHED", None, "CLAIM_MISMATCH")
    if record.get("advisory_id") != expected_advisory:
        return done("NOT_ESTABLISHED", None, "ADVISORY_MISMATCH")

    if artifact_path is not None:
        actual = file_sha256(artifact_path)
        if record.get("artifact_sha256") != actual:
            return done("CONTRADICTED", None, "ARTIFACT_SHA256_MISMATCH")

    return done("SUPPORTED", record["patched_verdict"], "TRUSTED_SIGNATURE_AND_BINDING_MATCH")
