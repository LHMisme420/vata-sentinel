"""Defensive tests for the skills.sh adapter. Offline, with a fake GitHub and skills.sh.

All skill content is synthetic and benign. Keys are generated per test.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest

from vata_sentinel import skills_sh
from vata_sentinel.cli import EXIT_INVALID_INPUT, EXIT_OK, EXIT_VERDICT_ABSTAINED, EXIT_VERDICT_CONTRADICTED
from vata_sentinel.cli import main as cli_main
from vata_sentinel.reporting.signing import canonical_json_bytes, generate_ed25519_keypair

SID = "example/skills/table-of-contents"
KEY_ID = "test-auditor"


def _md(name: str = "table-of-contents", body: str = "Formats a README table of contents.") -> bytes:
    return f"---\nname: {name}\ndescription: Synthetic benign skill.\n---\n\n{body}\n".encode()


BASE = {
    "README.md": b"# Example\n",
    "skills/table-of-contents/SKILL.md": _md(),
    "skills/table-of-contents/scripts/toc.py": b"def toc(lines):\n    return [l for l in lines if l.startswith('#')]\n",
    "skills/table-of-contents/.hidden": b"synthetic\n",
    "skills/table-of-contents/metadata.json": b"{}\n",
    "skills/other/SKILL.md": _md("other"),
}


def _blob_sha(b: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest()


def _h(s: str) -> str:
    return hashlib.sha1(s.encode()).hexdigest()


class FakeNet:
    def __init__(self) -> None:
        self.commits: dict[str, dict[str, bytes]] = {}
        self.modes: dict[str, dict[str, str]] = {}
        self.head = ""
        self.calls: list[str] = []
        self.tamper_blob: str | None = None
        self.truncated = False
        self.market_down = False
        self.audit_status = "pass"
        self.socket_hint = "a" * 64
        self.github_status: int | None = None

    def push(self, files: dict[str, bytes], modes: dict[str, str] | None = None) -> str:
        sha = _h(json.dumps({k: v.hex() for k, v in files.items()}, sort_keys=True) + json.dumps(modes or {}))
        self.commits[sha] = dict(files)
        self.modes[sha] = dict(modes or {})
        self.head = sha
        return sha

    def _tree(self, sha: str) -> list[dict]:
        files = self.commits[sha]
        dirs: set[str] = set()
        for p in files:
            parts = p.split("/")
            for i in range(1, len(parts)):
                dirs.add("/".join(parts[:i]))
        out = [{"path": d, "type": "tree", "mode": "040000",
                "sha": _h(json.dumps(sorted((k, v.hex()) for k, v in files.items() if k.startswith(d + "/"))))}
               for d in sorted(dirs)]
        for p, b in files.items():
            mode = self.modes[sha].get(p, "100644")
            out.append({"path": p, "type": "commit" if mode == "160000" else "blob", "mode": mode,
                        "sha": _blob_sha(b), "size": len(b)})
        return out

    def __call__(self, service: str, req_path: str) -> tuple[int, bytes]:
        url = skills_sh.service_url(service, req_path)
        self.calls.append(url)
        u = urlsplit(url)
        path = unquote(u.path)
        if u.hostname == "www.skills.sh":
            if self.market_down:
                raise skills_sh.SkillsShError("NETWORK_ERROR", "down")
            if path == "/api/search":
                return 200, json.dumps({"skills": [{"id": SID, "installs": 42}]}).encode()
            if path == f"/api/v1/skills/audit/{SID}":
                return 200, json.dumps({"id": SID, "audits": [
                    {"provider": "Socket", "slug": "socket", "status": self.audit_status,
                     "summary": "No alerts\x1b[31m", "auditedAt": "2026-12-01T00:00:00Z"}]}).encode()
            if path == f"/{SID}/security/socket":
                purl = "pkg:socket/skills-sh/" + SID.replace("/", "%2F") + "%2F@" + self.socket_hint
                return 200, f"<dd>{purl}</dd>".encode()
            return 404, b"{}"
        if u.hostname == "api.github.com":
            if self.github_status:
                return self.github_status, b"{}"
            rest = path.removeprefix("/repos/example/skills/")
            if rest.startswith("commits/"):
                ref = rest.removeprefix("commits/")
                sha = self.head if ref in ("HEAD", "main") else ref
                if sha not in self.commits:
                    return 422, b"{}"
                return 200, json.dumps({"sha": sha, "commit": {"tree": {"sha": _h("tree" + sha)}}}).encode()
            if rest.startswith("git/trees/"):
                t = rest.removeprefix("git/trees/")
                sha = next(c for c in self.commits if _h("tree" + c) == t)
                return 200, json.dumps({"sha": t, "tree": self._tree(sha), "truncated": self.truncated}).encode()
            return 404, b"{}"
        _, _, _, sha, rel = path.split("/", 4)
        body = self.commits[sha][rel]
        if self.tamper_blob == rel:
            body += b"x"
        return 200, body


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    net = FakeNet()
    commit = net.push(BASE)
    priv, pub = generate_ed25519_keypair()
    key = tmp_path / "auditor.key"
    key.write_text(priv)
    pubf = tmp_path / "auditor.pub.json"
    pubf.write_text(json.dumps({"key_id": KEY_ID, "alg": "ed25519", "public_key": pub}))
    monkeypatch.setattr(skills_sh, "make_fetcher", lambda token=None, timeout=20.0: net)
    return {"net": net, "commit": commit, "priv": priv, "pub": pub, "key": key, "pubf": pubf,
            "keys": {KEY_ID: pub}, "tmp": tmp_path}


def _record(env, result: str = "pass", **kw) -> Path:
    rec = skills_sh.build_record(env["net"], SID, env["commit"], "Test Auditor", result, **kw)
    p = env["tmp"] / f"record-{result}.json"
    p.write_text(json.dumps(skills_sh.sign_record(rec, env["priv"], KEY_ID)))
    return p


def _install(env, name: str = "installed") -> Path:
    d = env["tmp"] / name
    for p, b in BASE.items():
        if p.startswith("skills/table-of-contents/") and not p.endswith("metadata.json"):
            f = d / p.removeprefix("skills/table-of-contents/")
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b)
    return d


def _verify(env, rec, **kw):
    return skills_sh.verify_skill(SID, rec, env["keys"], fetch=env["net"], **kw)


def _resign(env, mutate) -> Path:
    """Sign an arbitrary mutated record body with the trusted key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    rec = copy.deepcopy(json.loads(_record(env).read_text())["record"])
    mutate(rec)
    sk = Ed25519PrivateKey.from_private_bytes(skills_sh._b64d(env["priv"]))
    sig = skills_sh._b64e(sk.sign(skills_sh.SIG_DOMAIN + canonical_json_bytes(rec)))
    p = env["tmp"] / "mutated.json"
    p.write_text(json.dumps({"record": rec, "signature": {"alg": "ed25519", "key_id": KEY_ID, "sig": sig}}))
    return p


def test_record_binds_commit_and_installable_files(env):
    rec = json.loads(_record(env).read_text())["record"]
    assert rec["commit"] == env["commit"]
    assert rec["skill_path"] == "skills/table-of-contents"
    assert set(rec["files"]) == {"SKILL.md", "scripts/toc.py", ".hidden"}
    assert rec["files"]["SKILL.md"] == hashlib.sha256(_md()).hexdigest()


def test_record_requires_full_commit(env):
    for bad in ("main", "HEAD", env["commit"][:12], ""):
        with pytest.raises(skills_sh.SkillsShError, match="COMMIT_REQUIRED"):
            skills_sh.build_record(env["net"], SID, bad, "A", "pass")


def test_unchanged_remote_and_local_supported(env):
    rec = _record(env)
    r = _verify(env, rec)
    assert r["verdict"] == "SUPPORTED" and r["pre_run_allowed"] is True
    assert any("benign" in x for x in r["limitations"])
    env["net"].calls.clear()
    r = _verify(env, rec, skill_dir=_install(env))
    assert r["verdict"] == "SUPPORTED"
    assert env["net"].calls == []


def test_unrelated_repo_change_still_supported(env):
    rec = _record(env)
    env["net"].push({**BASE, "README.md": b"# Changed\n"})
    assert _verify(env, rec)["verdict"] == "SUPPORTED"


@pytest.mark.parametrize("kind", ["changed", "added", "missing"])
def test_local_changes_contradicted(env, kind):
    rec = _record(env)
    d = _install(env)
    if kind == "changed":
        (d / "scripts/toc.py").write_bytes(b"# harmless edit\n")
    elif kind == "added":
        (d / ".extra").write_bytes(b"harmless\n")
    else:
        (d / ".hidden").unlink()
    r = _verify(env, rec, skill_dir=d)
    assert r["verdict"] == "CONTRADICTED" and r["pre_run_allowed"] is False
    assert len(r["diff"][kind]) == 1


@pytest.mark.parametrize("kind", ["changed", "added", "missing"])
def test_remote_changes_contradicted(env, kind):
    rec = _record(env)
    files = dict(BASE)
    p = "skills/table-of-contents/"
    if kind == "changed":
        files[p + "SKILL.md"] = _md(body="A harmless later edit.")
    elif kind == "added":
        files[p + "node_modules/x/index.js"] = b"// harmless\n"
    else:
        del files[p + "scripts/toc.py"]
    env["net"].push(files)
    r = _verify(env, rec)
    assert r["verdict"] == "CONTRADICTED" and len(r["diff"][kind]) == 1
    assert _verify(env, rec, ref=env["commit"])["verdict"] == "SUPPORTED"


def test_local_excluded_name_counts_as_added(env):
    rec = _record(env)
    d = _install(env)
    (d / "metadata.json").write_bytes(b"{}\n")
    assert _verify(env, rec, skill_dir=d)["diff"]["added"] == ["metadata.json"]


def test_relocated_or_duplicated_skill_contradicted(env):
    rec = _record(env)
    env["net"].push({**BASE, "table-of-contents/SKILL.md": _md()})
    r = _verify(env, rec)
    assert r["verdict"] == "CONTRADICTED" and "NEW_FOLDER_CLAIMS_SKILL" in r["reasons"]
    moved = {k.replace("skills/table-of-contents", "plugins/table-of-contents"): v for k, v in BASE.items()}
    env["net"].push(moved)
    r = _verify(env, rec)
    assert r["verdict"] == "CONTRADICTED" and "SKILL_RELOCATED" in r["reasons"]


def test_explicit_path_among_duplicates(env):
    env["commit"] = env["net"].push({**BASE, "table-of-contents/SKILL.md": _md()})
    with pytest.raises(skills_sh.SkillsShError, match="SKILL_PATH_AMBIGUOUS"):
        _record(env)
    rec = _record(env, skill_path="skills/table-of-contents")
    assert _verify(env, rec)["verdict"] == "SUPPORTED"
    with pytest.raises(skills_sh.SkillsShError, match="SKILL_NAME_MISMATCH"):
        _record(env, skill_path="skills/other")


def test_missing_unsigned_untrusted_tampered(env):
    tmp = env["tmp"]
    assert _verify(env, None)["reasons"] == ["AUDIT_RECORD_MISSING"]
    assert _verify(env, tmp / "nope.json")["reasons"] == ["AUDIT_RECORD_MISSING"]
    rec = _record(env)
    doc = json.loads(rec.read_text())

    raw = tmp / "raw.json"
    raw.write_text(json.dumps({"id": SID, "audits": [{"provider": "Socket", "status": "pass"}]}))
    assert _verify(env, raw)["reasons"] == ["UNSIGNED"]
    raw.write_text(json.dumps({"record": doc["record"]}))
    assert _verify(env, raw)["reasons"] == ["UNSIGNED"]

    other, _ = generate_ed25519_keypair()
    raw.write_text(json.dumps(skills_sh.sign_record(doc["record"], other, "someone-else")))
    assert _verify(env, raw)["reasons"] == ["UNTRUSTED_KEY"]
    raw.write_text(json.dumps(skills_sh.sign_record(doc["record"], other, KEY_ID)))
    assert _verify(env, raw)["reasons"] == ["SIGNATURE_INVALID"]

    doc["record"]["files"]["SKILL.md"] = "0" * 64
    raw.write_text(json.dumps(doc))
    r = _verify(env, raw)
    assert r["verdict"] == "NOT_ESTABLISHED" and r["reasons"] == ["SIGNATURE_INVALID"]


def test_duplicate_json_keys_rejected(env):
    text = _record(env).read_text()
    p = env["tmp"] / "dup.json"
    p.write_text(text[:-1] + ', "signature": null}')
    assert _verify(env, p)["reasons"] == ["RECORD_MALFORMED"]


@pytest.mark.parametrize("mutate,reason", [
    (lambda r: r.pop("commit"), "AUDITED_COMMIT_MISSING"),
    (lambda r: r.update(commit=None), "AUDITED_COMMIT_MISSING"),
    (lambda r: r.update(commit="main"), "AUDITED_COMMIT_INVALID"),
    (lambda r: r.update(audit={}), "AUDIT_MISSING"),
    (lambda r: r["files"].update({"../escape": "0" * 64}), "RECORD_UNSAFE_PATH"),
    (lambda r: r.update(skill_path="/etc"), "RECORD_UNSAFE_PATH"),
    (lambda r: r.update(extra=1), "RECORD_MALFORMED"),
    (lambda r: r.update(source="evil/repo"), "RECORD_MALFORMED"),
    (lambda r: r["audit"].update(basis="skills.sh"), "RECORD_MALFORMED"),
])
def test_invalid_signed_records_not_established(env, mutate, reason):
    r = _verify(env, _resign(env, mutate))
    assert r["verdict"] == "NOT_ESTABLISHED" and r["reasons"] == [reason]


def test_non_passing_or_other_skill_not_established(env):
    assert _verify(env, _record(env, "warn"))["reasons"] == ["AUDIT_NOT_PASSING"]
    r = skills_sh.verify_skill("example/skills/other", _record(env), env["keys"], fetch=env["net"])
    assert r["reasons"] == ["RECORD_FOR_DIFFERENT_SKILL"]


def test_marketplace_never_establishes_or_changes_verdict(env):
    r = _verify(env, None, with_marketplace=True)
    assert r["verdict"] == "NOT_ESTABLISHED"
    assert r["marketplace"]["trust"] == "ADVISORY_UNVERIFIED"
    assert r["marketplace"]["audited_commit"] is None
    rec = _record(env)
    env["net"].audit_status = "fail"
    assert _verify(env, rec, with_marketplace=True)["verdict"] == "SUPPORTED"
    env["net"].market_down = True
    r = _verify(env, rec, with_marketplace=True)
    assert r["verdict"] == "SUPPORTED" and r["marketplace"]["errors"]


def test_inspect_reports_advisory_data(env):
    out = skills_sh.inspect_skill(env["net"], f"https://skills.sh/{SID}")
    m = out["marketplace"]
    assert m["listed"] is True and m["installs"] == 42
    assert "\x1b" not in m["audits"][0]["summary"]
    assert m["socket_version_hint"]["kind"] == "snapshot_sha256"
    env["net"].socket_hint = out["github"]["tree_sha"]
    hint = skills_sh.inspect_skill(env["net"], SID)["marketplace"]["socket_version_hint"]
    assert hint["kind"] == "git_tree_sha1" and hint["matches_inspected_tree"] is True


def test_remote_failures_fail_closed(env):
    rec = _record(env)
    net = env["net"]
    net.tamper_blob = "skills/table-of-contents/SKILL.md"
    assert _verify(env, rec)["reasons"][0].startswith("BLOB_MISMATCH")
    net.tamper_blob = None
    net.truncated = True
    assert _verify(env, rec)["reasons"][0].startswith("TREE_TRUNCATED")
    net.truncated = False
    for status, code in ((403, "RATE_LIMITED_OR_FORBIDDEN"), (301, "REDIRECT_REFUSED"), (500, "HTTP_ERROR")):
        net.github_status = status
        r = _verify(env, rec)
        assert r["verdict"] == "NOT_ESTABLISHED" and r["reasons"][0].startswith(code)
    net.github_status = None
    for mode in ("120000", "160000"):
        net.push({**BASE, "skills/table-of-contents/link": b"../x"}, {"skills/table-of-contents/link": mode})
        assert _verify(env, rec)["reasons"][0].startswith("UNSUPPORTED_TREE_ENTRY")


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks and FIFOs")
def test_local_symlink_and_fifo_rejected(env):
    rec = _record(env)
    d = _install(env)
    (d / "link").symlink_to(d / "SKILL.md")
    assert _verify(env, rec, skill_dir=d)["reasons"][0].startswith("SYMLINK_IN_SKILL_DIR")
    (d / "link").unlink()
    (d / "dirlink").symlink_to(d / "scripts")
    assert _verify(env, rec, skill_dir=d)["reasons"][0].startswith("SYMLINK_IN_SKILL_DIR")
    (d / "dirlink").unlink()
    os.mkfifo(d / "pipe")
    assert _verify(env, rec, skill_dir=d)["reasons"][0].startswith("SPECIAL_FILE_IN_SKILL_DIR")
    assert _verify(env, rec, skill_dir=env["tmp"] / "absent")["verdict"] == "NOT_ESTABLISHED"


def test_root_skill_scopes(env):
    env["commit"] = env["net"].push({"SKILL.md": _md(), "README.md": b"readme\n"})
    rec = json.loads(_record(env).read_text())["record"]
    assert rec["skill_path"] == "" and set(rec["files"]) == {"SKILL.md", "README.md"}
    p = _record(env, scope="skill-file")
    assert set(json.loads(p.read_text())["record"]["files"]) == {"SKILL.md"}
    assert _verify(env, p)["verdict"] == "SUPPORTED"


@pytest.mark.parametrize("bad", ["example/skills", "mintlify.com/mintlify", "a/../b", "a/b/C D",
                                 "https://evil.example/a/b/c", "a/b/c?x=1"])
def test_invalid_skill_ids(bad):
    with pytest.raises(skills_sh.SkillsShError):
        skills_sh.parse_skill_id(bad)


@pytest.mark.parametrize("service,path,code", [
    ("evil.example", "/x", "HOST_NOT_ALLOWED"),
    ("https://api.github.com", "/x", "HOST_NOT_ALLOWED"),
    ("github-api", "//evil.example/x", "INVALID_REQUEST_PATH"),
    ("github-api", "@evil.example/x", "INVALID_REQUEST_PATH"),
    ("github-api", "/x\r\nHost: evil", "INVALID_REQUEST_PATH"),
])
def test_fetcher_fixed_services(service, path, code):
    with pytest.raises(skills_sh.SkillsShError, match=code):
        skills_sh.make_fetcher()(service, path)


def test_github_token_only_sent_to_github_api(monkeypatch):
    seen = []

    class Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n): return b"{}"

    class Opener:
        def open(self, req, timeout):
            seen.append((req.full_url, req.get_method(), req.get_header("Authorization")))
            return Resp()

    monkeypatch.setattr(skills_sh.urllib.request, "build_opener", lambda *a: Opener())
    get = skills_sh.make_fetcher("placeholder-token")
    for service in skills_sh.SERVICES:
        get(service, "/x")
    assert all(method == "GET" for _, method, _ in seen)
    assert [u for u, _, auth in seen if auth] == ["https://api.github.com/x"]


def test_frontmatter_and_slug():
    assert skills_sh.to_slug("My_Skill  Name!") == "my-skill-name"
    assert skills_sh.frontmatter_name(b'---\nname: "Quoted Name"\n---\n') == "Quoted Name"
    assert skills_sh.frontmatter_name(b"---\nname: plain # c\n---\n") == "plain"
    assert skills_sh.frontmatter_name(b"# no frontmatter\nname: x\n") is None
    assert skills_sh.frontmatter_name(b"---\ndescription: d\n---\nname: x\n") is None


def test_cli_round_trip_and_exit_codes(env, capsys):
    out = env["tmp"] / "cli-record.json"
    args = ["record-skills-sh-audit", SID, "--commit", env["commit"], "--auditor", "Test Auditor",
            "--result", "pass", "--sign-key", str(env["key"]), "--key-id", KEY_ID, "--out", str(out),
            "--with-marketplace"]
    assert cli_main(["inspect-skills-sh", SID]) == EXIT_OK
    assert cli_main(args) == EXIT_OK
    assert cli_main(args) == EXIT_INVALID_INPUT
    capsys.readouterr()
    base = ["verify-skills-sh", SID, "--pub", str(env["pubf"])]
    assert cli_main(base) == EXIT_VERDICT_ABSTAINED
    assert cli_main(base + ["--record", str(out)]) == EXIT_OK
    d = _install(env)
    assert cli_main(base + ["--record", str(out), "--skill-dir", str(d)]) == EXIT_OK
    (d / "SKILL.md").write_bytes(_md(body="harmless change"))
    capsys.readouterr()
    assert cli_main(base + ["--record", str(out), "--skill-dir", str(d)]) == EXIT_VERDICT_CONTRADICTED
    assert json.loads(capsys.readouterr().out)["diff"]["changed"] == ["SKILL.md"]
    assert cli_main(["verify-skills-sh", "bad", "--pub", str(env["pubf"])]) == EXIT_INVALID_INPUT


def test_cli_bad_key_not_echoed(env, capsys, monkeypatch):
    env["key"].write_text("not a key secret-value")
    rc = cli_main(["record-skills-sh-audit", SID, "--commit", env["commit"], "--auditor", "A", "--result", "pass",
                   "--sign-key", str(env["key"]), "--key-id", KEY_ID, "--out", str(env["tmp"] / "x.json")])
    assert rc == EXIT_INVALID_INPUT
    assert "secret-value" not in capsys.readouterr().err
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    assert cli_main(["inspect-skills-sh", SID, "--github-auth"]) == EXIT_INVALID_INPUT
