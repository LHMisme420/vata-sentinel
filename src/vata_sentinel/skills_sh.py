"""Read-only skills.sh adapter and commit-bound skill provenance check.

skills.sh lists agent skills that are hosted in GitHub repositories and shows
partner security audits for them. The published audit results do not name the
commit an audit covered, and marketplace data is unsigned. This module therefore
treats everything read from skills.sh as advisory and only trusts an audit record
that an operator explicitly created for an exact commit and signed with a pinned
Ed25519 key.

Commands:
  inspect-skills-sh        read-only view of skills.sh listing/audits and the GitHub files
  record-skills-sh-audit   sign an operator-attested record for one exact commit
  verify-skills-sh         read-only pre-run check against that record

Verdicts for claim skills_sh_audited_content_match:
  SUPPORTED        trusted signed record for this skill, passing audit, and every
                   file that would be installed matches the recorded files exactly
  CONTRADICTED     trusted record, but files were changed, added or removed, or the
                   skill now resolves to a different folder
  NOT_ESTABLISHED  missing, unsigned, untrusted, invalid or non-passing record,
                   missing commit, or the candidate files could not be read safely

A match shows only that the candidate bytes equal the recorded bytes. It never
shows that the content is benign. Skill content is never executed or imported.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import stat
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from vata_sentinel.reporting.signing import canonical_json_bytes
from vata_sentinel.skill_provenance import safe_rel

SCHEMA = "vata-skills-sh-audit-record-v1"
CLAIM = "skills_sh_audited_content_match"
SIG_DOMAIN = b"vata-skills-sh-audit-record-v1\n"

SKILLS_SH = "https://www.skills.sh"
HOST_ALLOWLIST = frozenset({"www.skills.sh", "api.github.com", "raw.githubusercontent.com"})

MAX_RESPONSE = 32 * 1024 * 1024
MAX_FILES = 2000
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_DISCOVERY_READS = 200

# Files the skills CLI (vercel-labs/skills, src/skills/hash.ts) leaves out when it
# copies a skill folder.
CLI_EXCLUDED_FILES = frozenset({"metadata.json"})
CLI_EXCLUDED_DIRS = frozenset({".git", "__pycache__", "__pypackages__"})

LIMITATIONS = [
    "A match shows only that the checked bytes equal the bytes in the signed audit record.",
    "It does not show that the recorded content is benign.",
    "The record is an attestation by its signer that the named commit was audited; "
    "VATA does not independently confirm that an audit took place.",
    "skills.sh audit results are advisory marketplace data and never establish trust.",
    "A remote check describes the GitHub commit it read; check the installed directory "
    "itself before running the skill.",
]

_OWNER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
_SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,199})")
_SHA1 = re.compile(r"[0-9a-f]{40}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_REF = re.compile(r"[A-Za-z0-9._/-]{1,200}")
_SOCKET_PURL = re.compile(r"pkg:socket/skills-sh/([^<\"'\s@]{1,400})@([0-9a-f]{64}|[0-9a-f]{40})\b")


class SkillsShError(ValueError):
    """A lookup or input problem. code is a stable reason string."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# --------------------------------------------------------------------------- HTTP

SERVICES = {
    "skills.sh": "https://www.skills.sh",
    "github-api": "https://api.github.com",
    "github-raw": "https://raw.githubusercontent.com",
}

# A transport takes a fixed service name and an absolute path on that service.
Fetch = Callable[[str, str], tuple[int, bytes]]


def service_url(service: str, path: str) -> str:
    """Build a URL on one of the fixed services. Callers cannot choose another host."""
    origin = SERVICES.get(service)
    if origin is None:
        raise SkillsShError("HOST_NOT_ALLOWED", str(service)[:80])
    if not path.startswith("/") or path.startswith("//") or any(c in path for c in "\\\r\n#"):
        raise SkillsShError("INVALID_REQUEST_PATH", "unsupported path")
    url = origin + path
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOST_ALLOWLIST or parts.netloc != parts.hostname:
        raise SkillsShError("HOST_NOT_ALLOWED", parts.hostname or "")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_fetcher(github_token: str | None = None, timeout: float = 20.0) -> Fetch:
    """Return a GET-only transport limited to skills.sh and GitHub. Redirects are refused."""
    opener = urllib.request.build_opener(_NoRedirect)

    def get(service: str, path: str) -> tuple[int, bytes]:
        url = service_url(service, path)
        host = urlsplit(url).hostname
        headers = {"User-Agent": "vata-sentinel-skills-sh", "Accept": "*/*"}
        if service == "github-api":
            headers["Accept"] = "application/vnd.github+json"
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            if github_token:
                headers["Authorization"] = f"Bearer {github_token}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                body = resp.read(MAX_RESPONSE + 1)
                status = resp.status
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(64 * 1024)
            except Exception:
                body = b""
            return exc.code, body
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            raise SkillsShError("NETWORK_ERROR", f"{host}: {type(exc).__name__}") from None
        if len(body) > MAX_RESPONSE:
            raise SkillsShError("RESPONSE_TOO_LARGE", host or "")
        return status, body

    return get


def _json(fetch: Fetch, service: str, path: str, *, allow_404: bool = False) -> Any:
    service_url(service, path)
    status, body = fetch(service, path)
    if status == 404 and allow_404:
        return None
    if status in (301, 302, 307, 308):
        raise SkillsShError("REDIRECT_REFUSED", "the repository may have been renamed")
    if status in (403, 429):
        raise SkillsShError("RATE_LIMITED_OR_FORBIDDEN", f"HTTP {status} from {service}")
    if status != 200:
        raise SkillsShError("HTTP_ERROR", f"HTTP {status} from {service}")
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise SkillsShError("MALFORMED_RESPONSE", service) from None


# --------------------------------------------------------------------------- identity

def parse_skill_id(value: str) -> tuple[str, str, str]:
    """Accept owner/repo/slug or a skills.sh URL for a GitHub-hosted skill."""
    text = value.strip()
    if text.startswith("https://"):
        parts = urlsplit(text)
        if parts.hostname not in ("skills.sh", "www.skills.sh") or parts.query or parts.fragment:
            raise SkillsShError("INVALID_SKILL_ID", "expected a skills.sh skill URL")
        text = parts.path.strip("/")
    segs = text.split("/")
    if len(segs) != 3:
        raise SkillsShError("INVALID_SKILL_ID", "expected owner/repo/slug for a GitHub-hosted skill")
    owner, repo, slug = segs
    if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo) or repo in (".", "..") or not _SLUG.fullmatch(slug):
        raise SkillsShError("INVALID_SKILL_ID", "unsupported owner, repository or slug")
    return owner.lower(), repo.lower(), slug


def skill_id_of(owner: str, repo: str, slug: str) -> str:
    return f"{owner}/{repo}/{slug}"


def to_slug(name: str) -> str:
    """Mirror toSkillSlug from vercel-labs/skills."""
    s = re.sub(r"[\s_]+", "-", name.lower())
    s = re.sub(r"[^a-z0-9-]", "", s)
    return re.sub(r"-+", "-", s).strip("-")


def frontmatter_name(content: bytes) -> str | None:
    """Return the top-level name from a SKILL.md frontmatter block, if it is a simple scalar."""
    text = content[:64 * 1024].decode("utf-8", "replace").lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None
    for line in lines[1:]:
        if line.strip() in ("---", "..."):
            return None
        m = re.match(r"^name:\s*(.+?)\s*$", line)
        if m:
            val = m.group(1)
            if val[:1] in ("'", '"'):
                end = val.find(val[0], 1)
                return val[1:end] if end > 0 else None
            val = re.split(r"\s+#", val, maxsplit=1)[0].strip()
            return val or None
    return None


def _clean(value: Any, limit: int = 300) -> str | None:
    if not isinstance(value, str):
        return None
    return "".join(ch for ch in value if ch.isprintable())[:limit]


# --------------------------------------------------------------------------- skills.sh

def fetch_marketplace(fetch: Fetch, owner: str, repo: str, slug: str) -> dict[str, Any]:
    """Read advisory skills.sh listing and audit data. Remote failures are reported, not raised."""
    sid = skill_id_of(owner, repo, slug)
    out: dict[str, Any] = {
        "trust": "ADVISORY_UNVERIFIED",
        "skill_id": sid,
        "page": f"{SKILLS_SH}/{sid}",
        "listed": None,
        "installs": None,
        "audits": [],
        "audit_status": "UNAVAILABLE",
        "audited_commit": None,
        "socket_version_hint": None,
        "errors": [],
    }
    try:
        data = _json(fetch, "skills.sh", f"/api/search?{urlencode({'q': slug, 'owner': owner})}")
        items = data.get("skills") if isinstance(data, dict) else None
        if isinstance(items, list):
            hit = next((i for i in items if isinstance(i, dict) and str(i.get("id", "")).lower() == sid), None)
            out["listed"] = hit is not None
            if hit is not None and isinstance(hit.get("installs"), int):
                out["installs"] = hit["installs"]
        else:
            out["errors"].append("search:MALFORMED_RESPONSE")
    except SkillsShError as exc:
        out["errors"].append(f"search:{exc.code}")
    try:
        data = _json(fetch, "skills.sh", f"/api/v1/skills/audit/{sid}", allow_404=True)
        if data is None:
            out["audit_status"] = "NONE"
        elif isinstance(data, dict) and str(data.get("id", "")).lower() == sid and isinstance(data.get("audits"), list):
            out["audit_status"] = "AVAILABLE"
            for a in data["audits"][:20]:
                if not isinstance(a, dict):
                    continue
                out["audits"].append({
                    "provider": _clean(a.get("provider"), 80),
                    "slug": _clean(a.get("slug"), 80),
                    "status": _clean(a.get("status"), 20),
                    "risk_level": _clean(a.get("riskLevel"), 20),
                    "audited_at": _clean(a.get("auditedAt"), 40),
                    "summary": _clean(a.get("summary")),
                })
        else:
            out["errors"].append("audit:MALFORMED_RESPONSE")
    except SkillsShError as exc:
        out["errors"].append(f"audit:{exc.code}")
    if any(a.get("slug") == "socket" for a in out["audits"]):
        try:
            status, body = fetch("skills.sh", f"/{sid}/security/socket")
            if status == 200:
                m = _SOCKET_PURL.search(body.decode("utf-8", "replace"))
                if m and m.group(1).lower().replace("%2f", "/").strip("/") == sid:
                    value = m.group(2)
                    out["socket_version_hint"] = {
                        "kind": "git_tree_sha1" if len(value) == 40 else "snapshot_sha256",
                        "value": value,
                        "source": "undocumented Socket package URL on the skills.sh audit page",
                    }
        except SkillsShError as exc:
            out["errors"].append(f"socket:{exc.code}")
    return out


# --------------------------------------------------------------------------- GitHub

class GitHubRepo:
    def __init__(self, fetch: Fetch, owner: str, repo: str) -> None:
        self.fetch = fetch
        self.owner, self.repo = owner, repo
        self.base = f"/repos/{owner}/{repo}"

    def commit(self, ref: str) -> tuple[str, str]:
        if not _REF.fullmatch(ref) or ".." in ref or ref.startswith("/"):
            raise SkillsShError("INVALID_REF", "unsupported ref")
        data = _json(self.fetch, "github-api", f"{self.base}/commits/{quote(ref, safe='')}")
        try:
            sha = data["sha"]
            tree = data["commit"]["tree"]["sha"]
        except (KeyError, TypeError):
            raise SkillsShError("MALFORMED_RESPONSE", "commit") from None
        if not (isinstance(sha, str) and _SHA1.fullmatch(sha) and isinstance(tree, str) and _SHA1.fullmatch(tree)):
            raise SkillsShError("MALFORMED_RESPONSE", "commit sha")
        if _SHA1.fullmatch(ref) and sha != ref:
            raise SkillsShError("COMMIT_MISMATCH", "GitHub returned a different commit")
        return sha, tree

    def tree(self, tree_sha: str) -> dict[str, dict[str, Any]]:
        data = _json(self.fetch, "github-api", f"{self.base}/git/trees/{tree_sha}?recursive=1")
        if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
            raise SkillsShError("MALFORMED_RESPONSE", "tree")
        if data.get("truncated"):
            raise SkillsShError("TREE_TRUNCATED", "repository tree is too large to list")
        entries: dict[str, dict[str, Any]] = {}
        for e in data["tree"]:
            if not isinstance(e, dict) or not isinstance(e.get("path"), str) or not safe_rel(e["path"]):
                raise SkillsShError("MALFORMED_RESPONSE", "tree entry")
            entries[e["path"]] = e
        return entries

    def blob(self, commit: str, entry: dict[str, Any]) -> bytes:
        size = entry.get("size")
        if not isinstance(size, int) or size < 0 or size > MAX_FILE_BYTES:
            raise SkillsShError("FILE_TOO_LARGE", entry["path"])
        path = f"/{self.owner}/{self.repo}/{commit}/{quote(entry['path'], safe='/')}"
        status, body = self.fetch("github-raw", path)
        if status != 200:
            raise SkillsShError("HTTP_ERROR", f"HTTP {status} fetching {entry['path']}")
        digest = hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest()
        if digest != entry.get("sha"):
            raise SkillsShError("BLOB_MISMATCH", entry["path"])
        return body


def _is_skill_md(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() == "skill.md"


def _folder(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _excluded(rel: str) -> bool:
    parts = rel.split("/")
    return parts[-1] in CLI_EXCLUDED_FILES or any(p in CLI_EXCLUDED_DIRS for p in parts[:-1])


def _skill_mds(tree: dict[str, dict[str, Any]]) -> list[str]:
    return sorted(
        p for p, e in tree.items()
        if e.get("type") == "blob" and _is_skill_md(p) and not _excluded(p)
        and "node_modules" not in p.split("/")[:-1]
    )


def _regular(entry: dict[str, Any]) -> bool:
    return entry.get("type") == "blob" and entry.get("mode") in ("100644", "100755")


def _named(body: bytes | None, slug: str) -> bool:
    name = frontmatter_name(body) if body is not None else None
    return bool(name) and to_slug(name) == slug


def resolve_skill_folder(gh: GitHubRepo, commit: str, tree: dict[str, dict[str, Any]], slug: str) -> str:
    """Find the single folder whose SKILL.md frontmatter name maps to slug."""
    mds = _skill_mds(tree)
    by_folder = [p for p in mds if _folder(p) and to_slug(_folder(p).rsplit("/", 1)[-1]) == slug]

    def matches(paths: list[str]) -> list[str]:
        paths = [p for p in paths if _regular(tree[p])]
        with ThreadPoolExecutor(max_workers=8) as pool:
            bodies = list(pool.map(lambda p: gh.blob(commit, tree[p]), paths))
        return [_folder(p) for p, b in zip(paths, bodies) if _named(b, slug)]

    found = matches(by_folder) if by_folder else []
    if not found:
        rest = [p for p in mds if p not in by_folder]
        if len(rest) > MAX_DISCOVERY_READS:
            raise SkillsShError("SKILL_PATH_REQUIRED", "too many skills to search; pass --skill-path")
        found = matches(rest)
    if not found:
        raise SkillsShError("SKILL_NOT_FOUND", f"no SKILL.md named {slug}")
    if len(found) > 1:
        raise SkillsShError("SKILL_PATH_AMBIGUOUS", ", ".join(f or "." for f in found[:10]))
    return found[0]


def other_matching_folders(gh: GitHubRepo, commit: str, tree: dict[str, dict[str, Any]], folder: str,
                           slug: str) -> list[str]:
    """Other folders named after slug whose SKILL.md also claims slug."""
    others = [p for p in _skill_mds(tree)
              if _folder(p) != folder and _folder(p) and to_slug(_folder(p).rsplit("/", 1)[-1]) == slug]
    if len(others) > 20:
        raise SkillsShError("SKILL_PATH_AMBIGUOUS", "too many candidate folders")
    found = []
    for p in others:
        if not _regular(tree[p]):
            raise SkillsShError("UNSUPPORTED_TREE_ENTRY", p)
        if _named(gh.blob(commit, tree[p]), slug):
            found.append(_folder(p))
    return sorted(found)


def _skill_md_in(tree: dict[str, dict[str, Any]], folder: str) -> str | None:
    prefix = f"{folder}/" if folder else ""
    hits = [p for p in tree if p.startswith(prefix) and "/" not in p[len(prefix):] and _is_skill_md(p)
            and tree[p].get("type") == "blob"]
    if len(hits) > 1:
        raise SkillsShError("SKILL_MD_AMBIGUOUS", folder or ".")
    return hits[0] if hits else None


def remote_files(gh: GitHubRepo, commit: str, tree: dict[str, dict[str, Any]], folder: str,
                 scope: str = "folder") -> tuple[dict[str, str], bytes | None]:
    """Hash the files the skills CLI would copy from folder at commit."""
    prefix = f"{folder}/" if folder else ""
    md = _skill_md_in(tree, folder)
    selected: list[tuple[str, dict[str, Any]]] = []
    total = 0
    for path, e in tree.items():
        if not path.startswith(prefix) or e.get("type") == "tree":
            continue
        rel = path[len(prefix):]
        if scope == "skill-file" and path != md:
            continue
        if _excluded(rel):
            continue
        if not _regular(e):
            raise SkillsShError("UNSUPPORTED_TREE_ENTRY", f"{rel} (symlink or submodule)")
        size = e.get("size")
        total += size if isinstance(size, int) else 0
        selected.append((rel, e))
    if len(selected) > MAX_FILES or total > MAX_TOTAL_BYTES:
        raise SkillsShError("SKILL_TOO_LARGE", f"{len(selected)} files, {total} bytes")
    with ThreadPoolExecutor(max_workers=8) as pool:
        bodies = list(pool.map(lambda item: gh.blob(commit, item[1]), selected))
    files = {rel: hashlib.sha256(b).hexdigest() for (rel, _), b in zip(selected, bodies)}
    md_body = next((b for (_, e), b in zip(selected, bodies) if e["path"] == md), None)
    return files, md_body


def _folder_tree_sha(tree: dict[str, dict[str, Any]], folder: str, root_tree: str) -> str:
    if not folder:
        return root_tree
    e = tree.get(folder)
    if not e or e.get("type") != "tree" or not _SHA1.fullmatch(str(e.get("sha"))):
        raise SkillsShError("SKILL_PATH_NOT_FOUND", folder)
    return e["sha"]


def _norm_path(path: str) -> str:
    p = path.strip("/")
    if p in ("", "."):
        return ""
    if _is_skill_md(p):
        p = _folder(p)
    if p and not safe_rel(p):
        raise SkillsShError("INVALID_SKILL_PATH", "unsafe path")
    return p


def snapshot(fetch: Fetch, skill_id: str, ref: str = "HEAD", skill_path: str | None = None,
             scope: str = "folder") -> dict[str, Any]:
    owner, repo, slug = parse_skill_id(skill_id)
    gh = GitHubRepo(fetch, owner, repo)
    commit, root_tree = gh.commit(ref)
    tree = gh.tree(root_tree)
    folder = _norm_path(skill_path) if skill_path is not None else resolve_skill_folder(gh, commit, tree, slug)
    if scope not in ("folder", "skill-file") or (scope == "skill-file" and folder):
        raise SkillsShError("INVALID_SCOPE", "skill-file scope is only for repository-root skills")
    tree_sha = _folder_tree_sha(tree, folder, root_tree)
    files, md = remote_files(gh, commit, tree, folder, scope)
    if md is None:
        raise SkillsShError("SKILL_MD_MISSING", folder or ".")
    if not _named(md, slug):
        raise SkillsShError("SKILL_NAME_MISMATCH", f"SKILL.md in {folder or '.'} is not named {slug}")
    return {
        "skill_id": skill_id_of(owner, repo, slug),
        "source": f"{owner}/{repo}",
        "slug": slug,
        "skill_path": folder,
        "scope": scope,
        "commit": commit,
        "tree_sha": tree_sha,
        "sibling_paths": other_matching_folders(gh, commit, tree, folder, slug),
        "files": dict(sorted(files.items())),
    }


def inspect_skill(fetch: Fetch, skill_id: str, ref: str = "HEAD", skill_path: str | None = None,
                  scope: str = "folder") -> dict[str, Any]:
    owner, repo, slug = parse_skill_id(skill_id)
    market = fetch_marketplace(fetch, owner, repo, slug)
    snap = snapshot(fetch, skill_id, ref, skill_path, scope)
    hint = market.get("socket_version_hint")
    if hint and hint["kind"] == "git_tree_sha1":
        hint["matches_inspected_tree"] = hint["value"] == snap["tree_sha"]
    return {
        "marketplace": market,
        "github": snap,
        "note": "skills.sh does not publish the commit an audit covered. Inspection is advisory; "
                "create a signed record with record-skills-sh-audit for the commit you audited.",
        "limitations": LIMITATIONS,
    }


# --------------------------------------------------------------------------- records

_RECORD_KEYS = {"schema", "skill_id", "source", "slug", "skill_path", "scope", "commit", "tree_sha",
                "sibling_paths", "files", "audit", "marketplace_observations"}
_AUDIT_KEYS = {"auditor", "result", "audited_at", "basis", "note"}


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text):
        raise ValueError("bad base64")
    t = text.rstrip("=")
    return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))


def build_record(fetch: Fetch, skill_id: str, commit: str, auditor: str, result: str, *,
                 skill_path: str | None = None, scope: str = "folder", audited_at: str | None = None,
                 note: str = "", include_marketplace: bool = False) -> dict[str, Any]:
    if not _SHA1.fullmatch(commit or ""):
        raise SkillsShError("COMMIT_REQUIRED", "pass the full 40-character lowercase commit SHA that was audited")
    if not auditor or not auditor.strip():
        raise SkillsShError("AUDITOR_REQUIRED", "name the auditor")
    if result not in ("pass", "warn", "fail"):
        raise SkillsShError("INVALID_AUDIT_RESULT", "expected pass, warn or fail")
    snap = snapshot(fetch, skill_id, commit, skill_path, scope)
    observations: dict[str, Any] = {}
    if include_marketplace:
        owner, repo, slug = parse_skill_id(skill_id)
        observations = fetch_marketplace(fetch, owner, repo, slug)
    record = {
        "schema": SCHEMA,
        **snap,
        "audit": {
            "auditor": auditor.strip(),
            "result": result,
            "audited_at": audited_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "basis": "operator-attested",
            "note": note,
        },
        "marketplace_observations": observations,
    }
    _validate_record(record)
    return record


def sign_record(record: dict[str, Any], private_key_b64: str, key_id: str) -> dict[str, Any]:
    _validate_record(record)
    if not key_id:
        raise SkillsShError("KEY_ID_REQUIRED", "pass --key-id")
    try:
        sk = Ed25519PrivateKey.from_private_bytes(_b64d(private_key_b64.strip()))
    except ValueError:
        raise SkillsShError("INVALID_SIGNING_KEY", "expected a raw base64url Ed25519 private key") from None
    sig = sk.sign(SIG_DOMAIN + canonical_json_bytes(record))
    return {"record": record, "signature": {"alg": "ed25519", "key_id": key_id, "sig": _b64e(sig)}}


def _validate_record(r: Any) -> None:
    def bad(code: str = "RECORD_MALFORMED") -> None:
        raise SkillsShError(code)

    if not isinstance(r, dict) or r.get("schema") != SCHEMA:
        bad()
    commit = r.get("commit")
    if commit in (None, ""):
        bad("AUDITED_COMMIT_MISSING")
    if set(r) != _RECORD_KEYS:
        bad()
    if not isinstance(commit, str) or not _SHA1.fullmatch(commit):
        bad("AUDITED_COMMIT_INVALID")
    if not isinstance(r["skill_id"], str):
        bad()
    try:
        owner, repo, slug = parse_skill_id(r["skill_id"])
    except SkillsShError:
        bad()
    if r["skill_id"] != skill_id_of(owner, repo, slug) or r["source"] != f"{owner}/{repo}" or r["slug"] != slug:
        bad()
    path = r["skill_path"]
    if not isinstance(path, str) or (path and not safe_rel(path)):
        bad("RECORD_UNSAFE_PATH")
    if r["scope"] not in ("folder", "skill-file") or (r["scope"] == "skill-file" and path):
        bad()
    if not isinstance(r["tree_sha"], str) or not _SHA1.fullmatch(r["tree_sha"]):
        bad()
    sibs = r["sibling_paths"]
    if not isinstance(sibs, list) or not all(isinstance(s, str) and safe_rel(s) for s in sibs):
        bad("RECORD_UNSAFE_PATH")
    files = r["files"]
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        bad()
    for k, v in files.items():
        if not safe_rel(k):
            bad("RECORD_UNSAFE_PATH")
        if not isinstance(v, str) or not _SHA256.fullmatch(v):
            bad()
    mds = [k for k in files if "/" not in k and _is_skill_md(k)]
    if len(mds) != 1 or (r["scope"] == "skill-file" and len(files) != 1):
        bad()
    audit = r["audit"]
    if audit in (None, {}):
        bad("AUDIT_MISSING")
    if not isinstance(audit, dict) or set(audit) != _AUDIT_KEYS or not all(isinstance(v, str) for v in audit.values()):
        bad()
    if not audit["auditor"].strip() or audit["basis"] != "operator-attested":
        bad()
    if audit["result"] not in ("pass", "warn", "fail"):
        bad()
    if not isinstance(r["marketplace_observations"], dict):
        bad()


def _load_strict(path: Path) -> Any:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_RECORD_BYTES:
        raise SkillsShError("RECORD_UNREADABLE")

    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    def reject(_):
        raise ValueError("non-finite")

    return json.loads(path.read_bytes().decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)


def load_trusted_record(path: Path | None, trusted_keys: dict[str, str]) -> tuple[dict[str, Any], str]:
    if path is None or not os.path.lexists(path):
        raise SkillsShError("AUDIT_RECORD_MISSING")
    try:
        doc = _load_strict(path)
    except SkillsShError:
        raise
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        raise SkillsShError("RECORD_MALFORMED") from None
    if not isinstance(doc, dict):
        raise SkillsShError("RECORD_MALFORMED")
    if "record" not in doc:
        # A bare record or a raw skills.sh audit response is not a signed record.
        raise SkillsShError("UNSIGNED")
    sig = doc.get("signature")
    if sig is None:
        raise SkillsShError("UNSIGNED")
    if set(doc) != {"record", "signature"} or not isinstance(sig, dict) or set(sig) != {"alg", "key_id", "sig"}:
        raise SkillsShError("SIGNATURE_MALFORMED")
    if sig["alg"] != "ed25519" or not isinstance(sig["key_id"], str):
        raise SkillsShError("SIGNATURE_MALFORMED")
    key_id = sig["key_id"]
    if key_id not in trusted_keys:
        raise SkillsShError("UNTRUSTED_KEY")
    try:
        pub = Ed25519PublicKey.from_public_bytes(_b64d(trusted_keys[key_id]))
        pub.verify(_b64d(sig["sig"]), SIG_DOMAIN + canonical_json_bytes(doc["record"]))
    except InvalidSignature:
        raise SkillsShError("SIGNATURE_INVALID") from None
    except (ValueError, TypeError):
        raise SkillsShError("SIGNATURE_MALFORMED") from None
    _validate_record(doc["record"])
    return doc["record"], key_id


# --------------------------------------------------------------------------- local files

def local_files(root: Path) -> dict[str, str]:
    """Hash every regular file under root. Symlinks and special files inside are rejected."""
    real = Path(os.path.realpath(root))
    if not real.is_dir():
        raise SkillsShError("SKILL_DIR_UNREADABLE")
    out: dict[str, str] = {}
    total = 0

    def onerror(exc: OSError) -> None:
        raise SkillsShError("SKILL_DIR_UNREADABLE", type(exc).__name__)

    for dirpath, dirnames, filenames in os.walk(real, followlinks=False, onerror=onerror):
        for d in dirnames:
            if os.path.islink(os.path.join(dirpath, d)):
                raise SkillsShError("SYMLINK_IN_SKILL_DIR", os.path.relpath(os.path.join(dirpath, d), real))
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = Path(os.path.relpath(full, real)).as_posix()
            mode = os.lstat(full).st_mode
            if stat.S_ISLNK(mode):
                raise SkillsShError("SYMLINK_IN_SKILL_DIR", rel)
            if not stat.S_ISREG(mode):
                raise SkillsShError("SPECIAL_FILE_IN_SKILL_DIR", rel)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
            fd = os.open(full, flags)
            h = hashlib.sha256()
            size = 0
            with os.fdopen(fd, "rb") as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise SkillsShError("SPECIAL_FILE_IN_SKILL_DIR", rel)
                for chunk in iter(lambda: f.read(65536), b""):
                    size += len(chunk)
                    if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES:
                        raise SkillsShError("SKILL_TOO_LARGE", rel)
                    h.update(chunk)
            total += size
            out[rel] = h.hexdigest()
            if len(out) > MAX_FILES:
                raise SkillsShError("SKILL_TOO_LARGE", "too many files")
    return out


# --------------------------------------------------------------------------- verification

def verify_skill(skill_id: str, record_path: Path | None, trusted_keys: dict[str, str], *,
                 skill_dir: Path | None = None, ref: str = "HEAD", fetch: Fetch | None = None,
                 with_marketplace: bool = False) -> dict[str, Any]:
    owner, repo, slug = parse_skill_id(skill_id)
    sid = skill_id_of(owner, repo, slug)
    res: dict[str, Any] = {"claim": CLAIM, "skill_id": sid, "limitations": LIMITATIONS}

    def done(verdict: str, *reasons: str) -> dict[str, Any]:
        res["verdict"] = verdict
        res["reasons"] = list(reasons)
        res["pre_run_allowed"] = verdict == "SUPPORTED"
        if with_marketplace and fetch is not None:
            res["marketplace"] = fetch_marketplace(fetch, owner, repo, slug)
        return res

    try:
        record, key_id = load_trusted_record(record_path, trusted_keys)
    except SkillsShError as exc:
        return done("NOT_ESTABLISHED", exc.code)
    res["record"] = {
        "key_id": key_id,
        "commit": record["commit"],
        "skill_path": record["skill_path"],
        "scope": record["scope"],
        "tree_sha": record["tree_sha"],
        "file_count": len(record["files"]),
        "audit": record["audit"],
    }
    if record["skill_id"] != sid:
        return done("NOT_ESTABLISHED", "RECORD_FOR_DIFFERENT_SKILL")
    if record["audit"]["result"] != "pass":
        return done("NOT_ESTABLISHED", "AUDIT_NOT_PASSING")

    expected = record["files"]
    extra: list[str] = []
    try:
        if skill_dir is not None:
            actual = local_files(skill_dir)
            res["candidate"] = {"kind": "local_directory", "path": str(skill_dir)}
        else:
            if fetch is None:
                return done("NOT_ESTABLISHED", "NO_CANDIDATE_SOURCE")
            gh = GitHubRepo(fetch, owner, repo)
            commit, root_tree = gh.commit(ref)
            tree = gh.tree(root_tree)
            folder = record["skill_path"]
            res["candidate"] = {"kind": "github", "ref": ref, "commit": commit, "skill_path": folder}
            present = (not folder) or (tree.get(folder, {}).get("type") == "tree")
            if present:
                actual, md = remote_files(gh, commit, tree, folder, record["scope"])
                res["candidate"]["tree_sha"] = _folder_tree_sha(tree, folder, root_tree)
            else:
                actual, md = {}, None
            if md is not None and not _named(md, slug):
                extra.append("SKILL_NAME_CHANGED")
            # A new folder that claims the same slug could be installed instead.
            new_paths = sorted(set(other_matching_folders(gh, commit, tree, folder, slug)) - set(record["sibling_paths"]))
            if new_paths:
                res["candidate"]["new_matching_paths"] = new_paths
                extra.append("SKILL_RELOCATED" if md is None else "NEW_FOLDER_CLAIMS_SKILL")
    except SkillsShError as exc:
        return done("NOT_ESTABLISHED", str(exc))
    except OSError as exc:
        return done("NOT_ESTABLISHED", f"SKILL_DIR_UNREADABLE: {type(exc).__name__}")

    changed = sorted(k for k in expected if k in actual and actual[k] != expected[k])
    missing = sorted(k for k in expected if k not in actual)
    added = sorted(k for k in actual if k not in expected)
    res["diff"] = {"changed": changed, "missing": missing, "added": added}
    if changed or missing or added:
        return done("CONTRADICTED", "FILES_DIFFER_FROM_AUDITED_RECORD", *extra)
    if extra:
        return done("CONTRADICTED", *extra)
    return done("SUPPORTED", "TRUSTED_AUDIT_RECORD_AND_ALL_FILES_MATCH")
