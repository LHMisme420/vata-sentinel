"""Shared pytest fixtures for VATA Sentinel tests."""

from __future__ import annotations

import importlib.metadata
from pathlib import Path

import pytest

# RC3: mcp-siu is loaded only from an installed distribution (the RC2 /workspace/mcp-siu source
# fallback was removed). Tests that exercise real mcp-siu execution therefore skip when the
# mcp-siu>=0.27.0 distribution is not installed in the test interpreter's environment.
_REAL_SIU_TESTS = {
    "test_siu_real_integration_traffic_canary_and_tamper",
    "test_end_to_end_cli_demo_and_verify_report",
    "test_siu_adapter_compatibility_diagnostics_when_authscan_missing",
    "test_phase2_boundary_prompt_injection_contained_end_to_end",
    "test_end_to_end_d1_crypto_verified_and_case_bundle",
    "test_forged_worker_signature_and_missing_key_trust_boundary",
    "test_stale_mapping_unknown_surface_and_rotation",
    "test_legitimate_scanner_traffic_zero_false_positives_and_cross_client_isolation",
    "test_malformed_cli_inputs_and_strict_exit_codes",
    "test_prospective_dec22_raw_d1_replay_through_sentinel",
    "test_duplicated_candidates_and_corrupt_d1_json_abstain_safely",
    "test_historical_dec19_21_raw_d1_mapped_and_unmapped_through_sentinel",
    "test_cli_workflows_from_neutral_directory",
}


def _installed_siu_available() -> bool:
    try:
        version = importlib.metadata.version("mcp-siu")
    except importlib.metadata.PackageNotFoundError:
        return False
    try:
        return tuple(int(x) for x in version.split(".")[:3]) >= (0, 27, 0)
    except ValueError:
        return False


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if _installed_siu_available():
        return
    skip = pytest.mark.skip(reason="installed mcp-siu>=0.27.0 distribution required (source checkouts are not used)")
    for item in items:
        if item.originalname in _REAL_SIU_TESTS or item.name.split("[")[0] in _REAL_SIU_TESTS:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def demo_dir(repo_root: Path) -> Path:
    return repo_root / "examples" / "synthetic_incident"
