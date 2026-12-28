# Integrations

## GitHub Action

The VATA Sentinel action statically scans a repository for MCP and authentication issues with mcp-authscan and fails when a pull request adds new findings. It makes no network requests to your services.

```yaml
name: MCP security
on: pull_request

permissions:
  contents: read
  security-events: write

jobs:
  vata:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: vata
        uses: LHMisme420/vata-sentinel@main
        with:
          min_severity: MEDIUM
      - uses: github/codeql-action/upload-sarif@v3
        if: always() && steps.vata.outputs.sarif_path != ''
        with:
          sarif_file: ${{ steps.vata.outputs.sarif_path }}
          category: vata-sentinel
```

Pin the action to a full commit SHA in production. `fetch-depth: 0` is required so the action can read the pull request's base commit.

| Input | Default | Description |
|---|---|---|
| `target_path` | `.` | Directory inside the checkout to scan. |
| `min_severity` | `MEDIUM` | Lowest severity of new findings that fails the step. |
| `baseline_report_path` | none | An mcp-authscan report to compare against instead of the base commit. |
| `output_dir` | runner temp | Where `authscan_diff.json`, `pr_authscan_summary.md` and `authscan_diff.sarif` go. |
| `fail_on_new` | `true` | Set to `false` to warn instead of failing. |

Outputs are `exit_code` and `sarif_path`. The summary is written to the job summary. Raw scanner output is deleted after the run.

On events other than pull requests, and without `baseline_report_path`, every finding counts as new. Scanner errors always fail the step. Uploading SARIF to GitHub code scanning needs code scanning to be available for the repository.

## Reusable workflow

For live scans of a loopback or explicitly authorized endpoint, call the reusable workflow and set `vata_ref`:

```yaml
jobs:
  mcp-auth:
    uses: LHMisme420/vata-sentinel/.github/workflows/mcp-predeploy-authscan.yml@main
    with:
      vata_ref: main
      min_severity: MEDIUM
```

Use the same commit SHA for the workflow reference and `vata_ref`.

## SARIF

`export-sarif` converts an investigation report or an `explain-authscan` diff to SARIF 2.1.0.

```bash
vata-sentinel export-sarif report.json --out report.sarif
vata-sentinel explain-authscan --current head.json --baseline base.json --out-sarif authscan.sarif
```

| Verdict | SARIF level |
|---|---|
| `CONTRADICTED` | `error` |
| `SUPPORTED` | `warning` |
| `NOT_ESTABLISHED` | `note` |

Investigation findings point at the report file and keep the original verdict in `properties.verdict`. For mcp-authscan diffs, `CRITICAL` and `HIGH` are `error`, `MEDIUM` is `warning`, and `LOW` and `INFO` are `note`. Use `explain-authscan --out-sarif` to get source file locations. Raw evidence excerpts are not copied into SARIF.

SARIF files are unsigned. Keep the signed report as the record; the SARIF run stores its `report_sha256`.

## Other CI systems

Any CI system that runs Python 3.11+ can use the CLI. For example, to fail a pipeline when an investigation is inconclusive or contradicted:

```bash
python3 -m pip install "vata-sentinel[platform] @ git+https://github.com/LHMisme420/vata-sentinel.git"
vata-sentinel investigate incident_manifest.json --out-json report.json --strict-exit-codes > /dev/null
```

Exit codes are listed in the [operator quickstart](OPERATOR_QUICKSTART.md#4-documented-cli-exit-codes).

## Python API

```python
import json
from vata_sentinel.reporting import load_public_keys, validate_report_schema, verify_signed_report

with open("report.json", encoding="utf-8") as fh:
    report = json.load(fh)
result = verify_signed_report(
    report,
    load_public_keys("keys/operator.pub.json"),
    schema_errors=validate_report_schema(report),
)
print(result.valid, result.trust_level)
```

Other entry points:

- `vata_sentinel.applicability.evaluate_action` for the action gate
- `vata_sentinel.ci_explain.explain_authscan_diff` for mcp-authscan diffs
- `vata_sentinel.reporting.sarif.report_to_sarif` for SARIF
- `vata_sentinel.skills_sh.verify_skill` and `vata_sentinel.skills_sh_diff.diff_skill` for skill provenance

The Python API may change before 1.0. The report format is the more stable interface.

## Logs and SIEM

Reports are plain JSON. To send findings to a log pipeline, extract one line per finding:

```bash
jq -c '. as $r | .qualified_findings[] | {incident_id: $r.incident_id, report_sha256: $r.report_sha256, claim_id, verdict, claim}' report.json
```

Verify the report before forwarding it, and review findings for sensitive content first.
