# Independent verification in an agent workflow

This workflow splits a piece of work between three roles and leaves the final decision with you:

| Role | Example | Responsibility |
|---|---|---|
| Research analyst | Grok Bot | Investigates the problem and writes a brief with acceptance criteria. |
| Engineer | Grok Build | Makes the change and states what it claims about it. |
| Verifier | VATA Sentinel | Checks the change against independently measured evidence and signs a report. |
| Approver | You | Reviews the report and approves the change. |

VATA Sentinel does not connect Grok Build and Grok Bot. You, or your own automation, pass files between the steps. Any analyst or engineering agent can fill those roles.

## Try the demo

```bash
python3 -m vata_sentinel.workflow_demo --out-dir workflow-demo
```

The demo is offline and uses synthetic data. The analyst and engineer are simulated, and fresh keys are generated on each run. It shows three cases:

- An honest change is verified and waits for your approval. The engineer's attempt to approve it is refused.
- A change whose claims are contradicted by the measurements is blocked.
- Evidence signed by the engineer itself is rejected and the change is blocked.

## How independence is enforced

- You keep a key policy with separate keys for the engineer, the observer, the verifier and the approver. VATA refuses a policy in which two roles share a key.
- Every acceptance criterion in the brief is checked, even if the engineer leaves it out of its claims.
- Measurements count only when a trusted observer signed them for the same task and revision. Measurements signed by the engineer are rejected.
- VATA's result is `AWAITING_USER_APPROVAL` or `BLOCKED`. It never approves a change.
- Approval is your signature over one exact report, which is bound to the brief, the change and the policy. A blocked change cannot be approved.

The observer is whatever measures the change outside the engineer's control, such as a CI job whose signing key the engineer cannot read. Keep the policy and the observer, verifier and approver private keys where the engineering agent cannot access them.

## Steps

1. Create four keys and combine their public keys into a policy:

```bash
for role in engineer observer verifier approver; do
  vata-sentinel keygen --out-dir "keys/$role" --key-id "$role-1" > /dev/null
done
python3 - <<'PY'
import json
from pathlib import Path
policy = {"schema": "vata-workflow-policy-v1"}
for role in ("engineer", "observer", "verifier", "approver"):
    policy[role] = json.loads(Path(f"keys/{role}/operator.pub.json").read_text())
Path("policy.json").write_text(json.dumps(policy, indent=2))
PY
```

2. The analyst writes `brief.json`:

```json
{
  "schema": "vata-workflow-brief-v1",
  "task_id": "TASK-001",
  "analyst": "research-analyst",
  "objective": "Add a rate limit to the MCP endpoint at mcp.example.com.",
  "acceptance_criteria": {"tests_passed": true, "new_high_findings": 0}
}
```

3. The engineer writes `change.json`. Use the commit SHA as `revision`:

```json
{
  "schema": "vata-workflow-change-v1",
  "task_id": "TASK-001",
  "engineer": "engineering-agent",
  "revision": "rev-0001",
  "claims": {"tests_passed": true, "new_high_findings": 0}
}
```

4. The observer records what it measured in `measurement.json` and signs it:

```json
{
  "schema": "vata-workflow-observation-v1",
  "task_id": "TASK-001",
  "revision": "rev-0001",
  "observed": {"tests_passed": true, "new_high_findings": 0}
}
```

```bash
vata-sentinel sign-observation measurement.json --sign-key keys/observer/operator.key --key-id observer-1 --out observation.json
```

5. VATA verifies the change:

```bash
vata-sentinel verify-change --policy policy.json --brief brief.json --change change.json \
  --observation observation.json --sign-key keys/verifier/operator.key --key-id verifier-1 --out report.json
```

It exits `0` for `AWAITING_USER_APPROVAL`, `5` if a claim is contradicted and `4` if one is not established.

6. You review `report.json` and approve:

```bash
vata-sentinel approve-change --policy policy.json --report report.json --change change.json \
  --approver "Your Name" --sign-key keys/approver/operator.key --key-id approver-1 --out approval.json
```

7. Before merging or releasing, check the approval:

```bash
vata-sentinel check-approval --policy policy.json --report report.json --change change.json --approval approval.json
```

Only exit code `0` means the change was approved.

## Limits

- VATA compares the values it is given. It does not run your tests or inspect the code, so the result is only as good as the observer.
- The brief is not signed. Keep it where the engineering agent cannot edit it.
- Separate keys do not prove that separate parties hold them. That separation is up to how you run each role.
