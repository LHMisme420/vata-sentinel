"""Canonical JSON, SHA-256 integrity, and Ed25519 signing/verification.

Wire-compatible with mcp_siu.opsign:
  - Canonical JSON: sort_keys=True, separators=(',', ':'), ensure_ascii=False, UTF-8
  - Raw 32-byte Ed25519 keys encoded as unpadded URL-safe base64
  - operator_signature block: {alg, key_id, public_key, sig, signed_sha256}
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

ALG = "ed25519"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    cleaned = text.strip()
    return base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic canonical JSON matching mcp_siu.certify.canon."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_ed25519_keypair() -> tuple[str, str]:
    """Return (private_key_b64, public_key_b64) in mcp-siu-opsign raw base64url format."""
    sk = Ed25519PrivateKey.generate()
    priv = sk.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub = sk.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return _b64e(priv), _b64e(pub)


def _unsigned_view(report: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in report.items() if k != "operator_signature"}


def compute_report_sha256(report: dict[str, Any]) -> str:
    """Compute SHA-256 over canonical report excluding report_sha256 and operator_signature."""
    body = {k: v for k, v in report.items() if k not in ("report_sha256", "operator_signature")}
    return sha256_hex(canonical_json_bytes(body))


def sign_report(report: dict[str, Any], private_key_b64: str, key_id: str) -> dict[str, Any]:
    """Finalize report_sha256 and attach an mcp-siu-opsign-compatible Ed25519 operator_signature."""
    priv_bytes = _b64d(private_key_b64)
    if len(priv_bytes) != 32:
        raise ValueError("Ed25519 private key must decode to 32 raw bytes.")
    sk = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    pub_b64 = _b64e(
        sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )

    out = dict(_unsigned_view(report))
    out["report_sha256"] = compute_report_sha256(out)
    signed_payload = canonical_json_bytes(out)
    sig_bytes = sk.sign(signed_payload)

    out["operator_signature"] = {
        "alg": ALG,
        "key_id": key_id,
        "public_key": pub_b64,
        "sig": _b64e(sig_bytes),
        "signed_sha256": sha256_hex(signed_payload),
    }
    return out


def load_public_keys(pub_path: str | Path) -> dict[str, str]:
    """Load trusted Ed25519 public keys from an mcp-siu-opsign pub JSON or keyring map."""
    raw = json.loads(Path(pub_path).read_text(encoding="utf-8"))
    if isinstance(raw, dict) and "public_key" in raw and "key_id" in raw:
        if raw.get("alg", ALG) != ALG:
            raise ValueError(f"Unsupported public key algorithm: {raw.get('alg')!r}")
        return {str(raw["key_id"]): str(raw["public_key"])}
    # mcp-authscan published keys.json form: a top-level JSON list of {key_id, alg, public_key}.
    if isinstance(raw, list):
        raw = {"keys": raw}
    if isinstance(raw, dict) and "keys" in raw and isinstance(raw["keys"], list):
        out: dict[str, str] = {}
        for item in raw["keys"]:
            if isinstance(item, dict) and "key_id" in item and "public_key" in item:
                out[str(item["key_id"])] = str(item["public_key"])
        if out:
            return out
    if isinstance(raw, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in raw.items()):
        return dict(raw)
    raise ValueError(f"Unrecognized public key file format: {pub_path}")


@dataclass(frozen=True)
class ReportVerificationResult:
    valid: bool
    integrity_ok: bool
    signature_ok: bool
    schema_ok: bool
    key_id: str | None
    errors: tuple[str, ...]
    trust_level: str = "VERIFICATION_FAILED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "integrity_ok": self.integrity_ok,
            "signature_ok": self.signature_ok,
            "schema_ok": self.schema_ok,
            "key_id": self.key_id,
            "trust_level": self.trust_level,
            "errors": list(self.errors),
        }


def verify_signed_report(
    report: dict[str, Any],
    trusted_public_keys: dict[str, str],
    schema_errors: list[str] | None = None,
) -> ReportVerificationResult:
    """Fail-closed verification of report schema, report_sha256, and Ed25519 operator_signature."""
    errors: list[str] = []
    if schema_errors:
        errors.extend(schema_errors)
    schema_ok = not bool(schema_errors)

    # 1. Self-hash integrity
    declared_hash = report.get("report_sha256")
    computed_hash = compute_report_sha256(report)
    integrity_ok = isinstance(declared_hash, str) and declared_hash == computed_hash
    if not integrity_ok:
        errors.append(
            f"Report self-hash mismatch: declared={declared_hash!r}, computed={computed_hash!r}."
        )

    # 2. Ed25519 operator signature (fail-closed)
    sig_block = report.get("operator_signature")
    signature_ok = False
    key_id: str | None = None

    if not isinstance(sig_block, dict):
        errors.append("Missing operator_signature block (fail-closed).")
    else:
        key_id = sig_block.get("key_id") if isinstance(sig_block.get("key_id"), str) else None
        alg = sig_block.get("alg")
        sig_b64 = sig_block.get("sig")
        signed_sha = sig_block.get("signed_sha256")
        embedded_pub = sig_block.get("public_key")

        if alg != ALG:
            errors.append(f"Unsupported signature algorithm {alg!r}; expected {ALG!r}.")
        elif not key_id or key_id not in trusted_public_keys:
            errors.append(f"Untrusted or unknown key_id {key_id!r}.")
        elif not isinstance(sig_b64, str) or not isinstance(signed_sha, str):
            errors.append("Malformed operator_signature fields.")
        else:
            trusted_pub_b64 = trusted_public_keys[key_id]
            if isinstance(embedded_pub, str) and embedded_pub != trusted_pub_b64:
                errors.append(f"Embedded public_key does not match trusted key for key_id={key_id!r}.")
            else:
                unsigned_payload = canonical_json_bytes(_unsigned_view(report))
                actual_signed_sha = sha256_hex(unsigned_payload)
                if signed_sha != actual_signed_sha:
                    errors.append(
                        f"signed_sha256 mismatch: declared={signed_sha!r}, actual={actual_signed_sha!r}."
                    )
                else:
                    try:
                        pub_bytes = _b64d(trusted_pub_b64)
                        sig_bytes = _b64d(sig_b64)
                        if len(pub_bytes) != 32 or len(sig_bytes) != 64:
                            raise ValueError("Invalid Ed25519 key or signature byte length.")
                        pk = Ed25519PublicKey.from_public_bytes(pub_bytes)
                        pk.verify(sig_bytes, unsigned_payload)
                        signature_ok = True
                    except (InvalidSignature, ValueError) as exc:
                        errors.append(f"Ed25519 signature verification failed: {exc}")

    valid = schema_ok and integrity_ok and signature_ok and not errors
    if valid and signature_ok:
        trust_level = "CRYPTOGRAPHICALLY_VERIFIED"
    elif not isinstance(sig_block, dict) and schema_ok and integrity_ok:
        trust_level = "UNSIGNED"
    else:
        trust_level = "VERIFICATION_FAILED"
    return ReportVerificationResult(
        valid=valid,
        integrity_ok=integrity_ok,
        signature_ok=signature_ok,
        schema_ok=schema_ok,
        key_id=key_id,
        errors=tuple(errors),
        trust_level=trust_level,
    )
