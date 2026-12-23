"""Signed investigation report generation and verification."""

from .generator import (
    DEFAULT_SCHEMA_PATH,
    build_investigation_report,
    render_markdown_summary,
    validate_report_schema,
    verify_case_bundle,
    write_case_bundle,
)
from .signing import (
    ReportVerificationResult,
    canonical_json_bytes,
    compute_report_sha256,
    generate_ed25519_keypair,
    load_public_keys,
    sha256_hex,
    sign_report,
    verify_signed_report,
)

__all__ = [
    "DEFAULT_SCHEMA_PATH",
    "ReportVerificationResult",
    "build_investigation_report",
    "render_markdown_summary",
    "validate_report_schema",
    "verify_case_bundle",
    "write_case_bundle",
    "canonical_json_bytes",
    "compute_report_sha256",
    "generate_ed25519_keypair",
    "load_public_keys",
    "sha256_hex",
    "sign_report",
    "verify_signed_report",
]
