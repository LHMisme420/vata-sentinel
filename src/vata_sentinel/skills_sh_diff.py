"""Read-only line-by-line diff between a reviewed skills.sh skill and its current files.

The reviewed side is read from the commit named in a trusted signed audit record,
or from a local copy, and every reviewed file must match the SHA-256 in that
record. Skill content is only read as bytes and is never executed or imported.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import stat
import unicodedata
from pathlib import Path
from typing import Any

from vata_sentinel import skills_sh
from vata_sentinel.skill_provenance import safe_rel
from vata_sentinel.skills_sh import Fetch, GitHubRepo, SkillsShError

MAX_DIFF_FILE_BYTES = 1024 * 1024
MAX_DIFF_LINES = 5000
MAX_LINE_CHARS = 2000


def _sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _visible(text: str) -> str:
    """Escape control, format and other invisible characters so output cannot hide or rewrite text."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == "\t" or (cat[0] != "C" and cat not in ("Zl", "Zp")):
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
    return "".join(out)


def _read_local(root: Path, rel: str) -> bytes:
    if not safe_rel(rel):
        raise SkillsShError("UNSAFE_PATH", rel)
    base = Path(os.path.realpath(root))
    full = base
    for part in rel.split("/"):
        full = full / part
        mode = os.lstat(full).st_mode
        if stat.S_ISLNK(mode):
            raise SkillsShError("SYMLINK_IN_SKILL_DIR", rel)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(full, flags)
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise SkillsShError("SPECIAL_FILE_IN_SKILL_DIR", rel)
        body = fh.read(skills_sh.MAX_FILE_BYTES + 1)
    if len(body) > skills_sh.MAX_FILE_BYTES:
        raise SkillsShError("SKILL_TOO_LARGE", rel)
    return body


class _Remote:
    def __init__(self, gh: GitHubRepo, commit: str, folder: str) -> None:
        self.gh = gh
        self.commit, root_tree = gh.commit(commit)
        self.tree = gh.tree(root_tree)
        self.prefix = f"{folder}/" if folder else ""

    def read(self, rel: str) -> bytes:
        entry = self.tree.get(self.prefix + rel)
        if entry is None or not skills_sh._regular(entry):
            raise SkillsShError("FILE_UNAVAILABLE", rel)
        return self.gh.blob(self.commit, entry)


def _lines(body: bytes) -> list[str] | None:
    if b"\0" in body:
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    parts = text.split("\n")
    lines = [p + "\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _file_diff(rel: str, old: bytes | None, new: bytes | None, context: int, budget: list[int]) -> dict[str, Any]:
    status = "added" if old is None else "removed" if new is None else "changed"
    entry: dict[str, Any] = {
        "path": rel,
        "status": status,
        "reviewed_sha256": _sha(old) if old is not None else None,
        "current_sha256": _sha(new) if new is not None else None,
    }
    before, after = old or b"", new or b""
    if max(len(before), len(after)) > MAX_DIFF_FILE_BYTES:
        entry["omitted"] = "FILE_TOO_LARGE_FOR_DIFF"
        return entry
    a, b = _lines(before), _lines(after)
    if a is None or b is None:
        entry["omitted"] = "BINARY_OR_NON_UTF8"
        return entry
    if budget[0] <= 0:
        entry["omitted"] = "DIFF_OUTPUT_LIMIT"
        return entry
    lines: list[str] = []
    added = removed = 0
    truncated = False
    for i, raw in enumerate(difflib.unified_diff(a, b, fromfile=f"reviewed/{rel}", tofile=f"current/{rel}", n=context)):
        if i >= 2:
            if raw.startswith("+"):
                added += 1
            elif raw.startswith("-"):
                removed += 1
        if budget[0] <= 0:
            truncated = True
            continue
        budget[0] -= 1
        body = raw[:-1] if raw.endswith("\n") else raw
        if len(body) > MAX_LINE_CHARS:
            body = body[:MAX_LINE_CHARS] + " [line truncated]"
        lines.append(_visible(body))
        if not raw.endswith("\n"):
            lines.append("\\ No newline at end of file")
    entry.update({"lines_added": added, "lines_removed": removed, "unified_diff": lines, "truncated": truncated})
    return entry


def diff_skill(skill_id: str, record_path: Path | None, trusted_keys: dict[str, str], *,
               skill_dir: Path | None = None, ref: str = "HEAD", fetch: Fetch | None = None,
               reviewed_dir: Path | None = None, context: int = 3) -> dict[str, Any]:
    """Verify a skill against its signed record and show what changed, line by line."""
    if context < 0 or context > 50:
        raise SkillsShError("INVALID_CONTEXT", "context must be between 0 and 50")
    res = skills_sh.verify_skill(skill_id, record_path, trusted_keys, skill_dir=skill_dir, ref=ref, fetch=fetch)
    res["file_diffs"] = []
    res["diff_complete"] = res["verdict"] != "NOT_ESTABLISHED"
    if res["verdict"] != "CONTRADICTED":
        return res

    def unavailable(reason: str) -> dict[str, Any]:
        res.update({"verdict": "NOT_ESTABLISHED", "reasons": [reason], "pre_run_allowed": False,
                    "file_diffs": [], "diff_complete": False})
        return res

    owner, repo, _ = skills_sh.parse_skill_id(skill_id)
    try:
        record, _ = skills_sh.load_trusted_record(record_path, trusted_keys)
        if record["commit"] != res["record"]["commit"] or record["tree_sha"] != res["record"]["tree_sha"]:
            return unavailable("AUDIT_RECORD_CHANGED_DURING_DIFF")
        folder = record["skill_path"]
        gh = GitHubRepo(fetch, owner, repo) if fetch is not None else None

        if reviewed_dir is not None:
            read_old = lambda rel: _read_local(reviewed_dir, rel)  # noqa: E731
            res["reviewed_source"] = {"kind": "local_directory", "path": str(reviewed_dir)}
        elif gh is not None:
            read_old = _Remote(gh, record["commit"], folder).read
            res["reviewed_source"] = {"kind": "github", "commit": record["commit"]}
        else:
            return unavailable("NO_REVIEWED_SOURCE")

        if skill_dir is not None:
            current = skills_sh.local_files(skill_dir)
            read_new = lambda rel: _read_local(skill_dir, rel)  # noqa: E731
        else:
            remote = _Remote(gh, res["candidate"]["commit"], folder)
            present = (not folder) or (remote.tree.get(folder, {}).get("type") == "tree")
            current = skills_sh.remote_files(gh, remote.commit, remote.tree, folder, record["scope"])[0] if present else {}
            read_new = remote.read

        expected = record["files"]
        changed = sorted(k for k in expected if k in current and current[k] != expected[k])
        missing = sorted(k for k in expected if k not in current)
        added = sorted(k for k in current if k not in expected)
        if res["diff"] != {"changed": changed, "missing": missing, "added": added}:
            return unavailable("CANDIDATE_CHANGED_DURING_DIFF")

        budget = [MAX_DIFF_LINES]
        diffs = []
        for rel in sorted(changed + missing + added):
            old = new = None
            if rel in expected:
                old = read_old(rel)
                if _sha(old) != expected[rel]:
                    return unavailable(f"REVIEWED_CONTENT_MISMATCH: {rel}")
            if rel in current:
                new = read_new(rel)
                if _sha(new) != current[rel]:
                    return unavailable(f"CANDIDATE_CHANGED_DURING_DIFF: {rel}")
            diffs.append(_file_diff(rel, old, new, context, budget))
    except SkillsShError as exc:
        return unavailable(str(exc))
    except OSError as exc:
        return unavailable(f"CONTENT_UNREADABLE: {type(exc).__name__}")

    res["file_diffs"] = diffs
    res["diff_complete"] = not any(d.get("omitted") or d.get("truncated") for d in diffs)
    return res


def render_diff_text(res: dict[str, Any]) -> str:
    out = [f"{res['skill_id']}: {res['verdict']} ({_visible(', '.join(res['reasons']))})"]
    if "record" in res:
        out.append(f"reviewed commit: {res['record']['commit']}")
    cand = res.get("candidate") or {}
    if cand.get("commit"):
        out.append(f"current commit: {cand['commit']}")
    elif cand.get("path"):
        out.append(f"current directory: {_visible(cand['path'])}")
    for d in res["file_diffs"]:
        out.append("")
        out.append(f"# {_visible(d['path'])}: {d['status']}")
        if d.get("omitted"):
            out.append(f"# content not shown ({d['omitted']}): {d['reviewed_sha256']} -> {d['current_sha256']}")
            continue
        out.extend(d["unified_diff"])
        if d.get("truncated"):
            out.append("# diff truncated")
    return "\n".join(out) + "\n"
