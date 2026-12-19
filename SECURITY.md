# Security Notes for VATA Sentinel

## Demo-only cryptographic keys

The Ed25519 key material under `examples/synthetic_incident/keys/` is **synthetic and demo-only**:

| File | Type | Purpose |
| --- | --- | --- |
| `operator.key` | **Private key** (raw 32-byte Ed25519 seed, unpadded base64url) | Signs the synthetic demo investigation report so the demo is reproducible offline. |
| `operator.pub.json` | Public key (`key_id: vata-demo-operator-1`) | Trusted public key used to verify the demo report signature. |
| `honeypot.pub.json` | Public key (`key_id: vata-demo-honeypot-1`) | Public key used to verify the synthetic MCP-SIU canary token. |

These keys were generated solely for the synthetic incident example and exist only to make offline demo verification reproducible. They are **not** production keys, protect no real data, and **must never be used in production** or for signing anything outside this demo.

In production, private signing keys must be held in an HSM/KMS or other hardware-backed vault, with key rotation and revocation, and must never be committed to source control.

## API keys

No API keys are committed to this repository. The optional live Grok provider (`GrokLLMProvider`) reads `XAI_API_KEY` from the environment at runtime. The shipped competition demo runs with `DeterministicDemoProvider` and does not call the Grok API.

## Reporting issues

Please report suspected security issues to the repository maintainer (GitHub: `LHMisme420`) rather than opening a public issue with sensitive details.
