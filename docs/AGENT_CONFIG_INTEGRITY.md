# Agent Configuration Integrity Check

Offline, read-only integrity pinning for caller-specified coding-agent configuration files (for example `.claude/settings.json` and `.mcp.json`).

## Why

Attackers targeting developer workstations tamper with coding-agent configuration files to alter permissions, hooks, or MCP server definitions. This check reuses the `skills.sh` Ed25519 signing model to pin reviewed SHA-256 digests and flag changed, added, or missing files.

## Commands

Record reviewed hashes (writes a new signed record, never overwrites):

```bash
vata-sentinel record-agent-config \
  --root /path/to/workspace \
  --profile dev-agent \
  --file .claude/settings.json \
  --file .mcp.json \
  --dir .claude \
  --reviewer "operator" \
  --sign-key operator.key \
  --key-id operator-1 \
  --out agent-config-record.json
```

Verify offline (read-only):

```bash
vata-sentinel verify-agent-config \
  --root /path/to/workspace \
  --record agent-config-record.json \
  --pub operator.pub.json \
  --expected-profile dev-agent
```

## Verdicts and exit codes

| Verdict | Exit code | Meaning |
|---|---|---|
| `SUPPORTED` | `0` | Trusted signature, passing review, and every file matches with no changes, additions, or removals. |
| `CONTRADICTED` | `5` | Trusted signature and passing review, but one or more files were changed, added, or removed. |
| `NOT_ESTABLISHED` | `4` | Missing, unsigned, untrusted, invalid, malformed, or non-passing record, profile mismatch, or unsafe/unreadable path (including symlinks or path traversal). |
| CLI/input error | `10` | Malformed CLI arguments, unsafe path during recording, or unreadable key file. |

## Security boundaries and limitations

- **Secrets hygiene:** Config file contents are stream-hashed in memory only and are never stored in records, printed to stdout/stderr, or included in error messages.
- **Path safety:** Path traversal (`..`), absolute paths, symlinks (on root, intermediate directories, target files, or record files), and non-regular files (FIFOs, devices, sockets) are rejected fail-closed.
- **What a match does not prove:** A match proves only that on-disk bytes equal the reviewed bytes at verification time. It does not prove that the configuration is benign or that an agent's runtime state matches disk.
