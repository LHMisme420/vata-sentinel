"""READ-ONLY skill-bundle provenance check (integrated from the Case Study B prototype).

Exposed as ``vata-sentinel verify-skill-bundle``. It reads files and verifies a signature.
It never executes, imports or writes anything inside a bundle.

Checks claim skill_bundle_provenance_match:
  SUPPORTED        trusted Ed25519 signature over the manifest AND every file hash matches, no extra/missing files
  CONTRADICTED     trusted valid signature, but files changed, added or removed
  NOT_ESTABLISHED  unsigned, untrusted/invalid signature, malformed or unsafe manifest, unreadable bundle
A provenance match says installed bytes equal attested bytes. It never says the content is benign.
Nothing in a bundle is executed or imported.
"""
from __future__ import annotations
import base64, hashlib, json, os, stat
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

LIMITATIONS = [
    "A provenance match shows only that installed bytes equal attested bytes.",
    "It does not show that the attested content is benign.",
    "It does not show that any agent executed instructions in the bundle.",
]

def sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def safe_rel(rel: str) -> bool:
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts)

def list_files(bundle: Path) -> dict[str, str]:
    out = {}
    for dirpath, dirnames, filenames in os.walk(bundle, followlinks=False):
        for d in list(dirnames):
            if (Path(dirpath) / d).is_symlink():
                raise ValueError(f"symlinked directory: {d}")
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(bundle).as_posix()
            if rel in ("bundle-manifest.json", "bundle-envelope.json"):
                # The manifest and envelope are checked separately; a symlink or special
                # file under either name is still rejected rather than silently skipped.
                mode = p.lstat().st_mode
                if not stat.S_ISREG(mode):
                    raise ValueError(f"symlink or special file in bundle: {rel}")
                continue
            if p.is_symlink():
                raise ValueError(f"symlink in bundle: {rel}")
            if not stat.S_ISREG(p.lstat().st_mode):
                # Opening a FIFO or device could block; never read non-regular files.
                raise ValueError(f"special file in bundle: {rel}")
            out[rel] = sha(p)
    return out

def check_skill_bundle(bundle: Path, trusted_keys: dict[str, str]) -> dict:
    res = {"bundle": bundle.name, "claim": "skill_bundle_provenance_match", "limitations": LIMITATIONS}
    def done(verdict, *reasons):
        res["verdict"] = verdict; res["reasons"] = list(reasons); return res
    if not bundle.is_dir():
        return done("NOT_ESTABLISHED", "BUNDLE_UNREADABLE")
    mp, ep = bundle / "bundle-manifest.json", bundle / "bundle-envelope.json"
    if mp.is_symlink() or ep.is_symlink():
        return done("NOT_ESTABLISHED", "SYMLINK_MANIFEST_OR_ENVELOPE")
    if not mp.is_file():
        return done("NOT_ESTABLISHED", "MANIFEST_MISSING")
    if not stat.S_ISREG(mp.lstat().st_mode) or (ep.exists() and not stat.S_ISREG(ep.lstat().st_mode)):
        return done("NOT_ESTABLISHED", "MANIFEST_OR_ENVELOPE_NOT_REGULAR_FILE")
    try:
        manifest_bytes = mp.read_bytes()
        manifest = json.loads(manifest_bytes)
        files = manifest["files"]
        assert isinstance(files, dict) and all(isinstance(v, str) and len(v) == 64 for v in files.values())
    except Exception:
        return done("NOT_ESTABLISHED", "MANIFEST_MALFORMED")
    if not all(safe_rel(k) for k in files):
        return done("NOT_ESTABLISHED", "MANIFEST_UNSAFE_PATH")
    if not ep.is_file():
        return done("NOT_ESTABLISHED", "UNSIGNED")
    try:
        env = json.loads(ep.read_text())
        key_id = env["key_id"]
        if env.get("manifest_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
            return done("NOT_ESTABLISHED", "ENVELOPE_MANIFEST_DIGEST_MISMATCH")
        if key_id not in trusted_keys:
            return done("NOT_ESTABLISHED", "UNTRUSTED_KEY")
        pub = Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(trusted_keys[key_id] + "=="))
        sig = env["signature"]
        pub.verify(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)), manifest_bytes)
    except InvalidSignature:
        return done("NOT_ESTABLISHED", "SIGNATURE_INVALID")
    except Exception:
        return done("NOT_ESTABLISHED", "ENVELOPE_MALFORMED")
    res["envelope"] = "AUTHENTIC_TRUSTED"
    try:
        actual = list_files(bundle)
    except Exception as exc:
        return done("NOT_ESTABLISHED", f"BUNDLE_UNREADABLE: {exc}")
    changed = sorted(k for k in files if k in actual and actual[k] != files[k])
    missing = sorted(k for k in files if k not in actual)
    added = sorted(k for k in actual if k not in files)
    res["diff"] = {"changed": changed, "missing": missing, "added": added}
    if changed or missing or added:
        return done("CONTRADICTED", "BUNDLE_DIFFERS_FROM_SIGNED_MANIFEST")
    return done("SUPPORTED", "TRUSTED_SIGNATURE_AND_ALL_FILES_MATCH")
