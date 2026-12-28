# skills.sh skill provenance

VATA Sentinel can tie an audit of a GitHub-hosted skills.sh skill to the exact commit and files that were audited, and check later that the files an agent would install or run are still those files.

## What skills.sh publishes

Checked on December 28, 2026:

| Data | Source | Notes |
|---|---|---|
| Listing and install count | `https://www.skills.sh/api/search` | Used by the `vercel-labs/skills` CLI. Gives `owner/repo/slug`. |
| Audit results | `https://www.skills.sh/api/v1/skills/audit/owner/repo/slug` | Provider, status, risk level, summary and `auditedAt`. No commit or file hash. |
| Socket version hint | `https://www.skills.sh/owner/repo/slug/security/socket` | An undocumented package URL that ends in either a 40-character Git tree SHA of the skill folder or a 64-character snapshot hash. |
| Skill files | GitHub | skills.sh does not publish the folder path inside the repository; VATA finds it from the `SKILL.md` frontmatter `name`. |

The documented `/api/v1/skills` listing and detail endpoints require a Vercel OIDC token and are not used. skills.sh's `robots.txt` disallows `/api/` for crawlers; VATA makes single on-demand requests to the same endpoints the skills CLI uses.

Because skills.sh does not publish the commit an audit covered and its data is unsigned, VATA never infers an audited commit from it. Marketplace data is reported as `ADVISORY_UNVERIFIED` and cannot make a check pass or fail. Trust comes only from a record that you sign for an exact commit.

## Commands

Inspect a skill (read-only):

```bash
vata-sentinel inspect-skills-sh anthropics/skills/frontend-design
```

This prints the advisory skills.sh data and the files at `HEAD` (or `--ref`), including the full commit SHA.

Record an audit of one exact commit:

```bash
vata-sentinel record-skills-sh-audit anthropics/skills/frontend-design \
  --commit <40-character commit SHA> --auditor "Your team" --result pass \
  --sign-key ./keys/auditor.key --key-id auditor-1 --out ./records/frontend-design.json
```

`--commit` must be a full commit SHA; branch names are refused. The record stores the skill ID, the repository folder, the commit, the folder's Git tree SHA and the SHA-256 of every file the skills CLI would copy. It is signed with Ed25519 using the same raw base64url key format as the rest of VATA Sentinel. `--out` is never overwritten.

Check before installing or running (read-only):

```bash
# Files GitHub would serve now (or at --ref)
vata-sentinel verify-skills-sh anthropics/skills/frontend-design \
  --record ./records/frontend-design.json --pub ./keys/auditor.pub.json

# The installed directory itself, with no network access
vata-sentinel verify-skills-sh anthropics/skills/frontend-design \
  --record ./records/frontend-design.json --pub ./keys/auditor.pub.json \
  --skill-dir .agents/skills/frontend-design || exit 1
```

| Verdict | Exit | Meaning |
|---|---|---|
| `SUPPORTED` | 0 | A trusted, passing record for this skill, and every file matches exactly. |
| `CONTRADICTED` | 5 | Files were changed, added or removed, or a new folder claims the same skill. |
| `NOT_ESTABLISHED` | 4 | No record, unsigned, untrusted or invalid signature, missing or invalid commit, missing or non-passing audit, a record for another skill, or files that could not be read safely. |

Only exit code 0 should let the skill run. `--with-marketplace` adds advisory skills.sh data to the output. `--github-auth` sends `GITHUB_TOKEN` or `GH_TOKEN` to `api.github.com` only, which raises GitHub's rate limit.

See what changed since the review (read-only):

```bash
# Reviewed commit against the files GitHub serves now
vata-sentinel diff-skills-sh anthropics/skills/frontend-design \
  --record ./records/frontend-design.json --pub ./keys/auditor.pub.json --format text

# Fully offline: a saved copy of the reviewed files against the installed directory
vata-sentinel diff-skills-sh anthropics/skills/frontend-design \
  --record ./records/frontend-design.json --pub ./keys/auditor.pub.json \
  --reviewed-dir ./reviewed/frontend-design --skill-dir .agents/skills/frontend-design
```

`diff-skills-sh` runs the same check as `verify-skills-sh` and uses the same exit codes. When files differ, it shows a unified diff for each changed, added or removed file. The reviewed side comes from the commit in the signed record, or from `--reviewed-dir`, and every reviewed file must match the SHA-256 in that record. If the reviewed content is unavailable or does not match, the result is `NOT_ESTABLISHED` and no diff is shown.

Control and invisible characters in the diff are escaped. Binary files, files over 1 MiB and output past 5,000 diff lines are left out, and `diff_complete` is then `false`. The default output is JSON; `--format text` prints a readable diff and `--context` sets the surrounding lines.

## Behavior

- Requests are HTTPS GETs to `www.skills.sh`, `api.github.com` and `raw.githubusercontent.com`. Redirects are refused, so a renamed repository fails closed.
- Each file fetched from GitHub is checked against its Git blob SHA in the commit's tree.
- Recorded files follow the skills CLI copy rules: `metadata.json` files and `.git`, `__pycache__` and `__pypackages__` directories are left out. A local directory check counts every file present, so any of those names found there is reported as added.
- Symlinks, submodules and special files inside a skill are rejected. The `--skill-dir` path itself may be a symlink, as the skills CLI creates for agent directories.
- Skill content is only hashed or, for `diff-skills-sh`, read as text. It is never executed or imported.

## Limitations

- A `SUPPORTED` result means the bytes match the signed record. It does not mean the skill is benign, and it cannot catch a skill that was already malicious when it was audited.
- The record is the signer's statement that the commit was audited. VATA does not confirm that the audit happened.
- A remote check covers only the commit it read. Check the installed directory with `--skill-dir` before running, and run that same directory.
- File modes, including the executable bit, are not compared.
- Agents that rewrite `SKILL.md` on install, `--rename`, and line-ending conversion produce `CONTRADICTED`.
- For a skill at the repository root, the default scope is the whole repository, as the skills CLI copies it after a clone. Use `--scope skill-file` for the `SKILL.md`-only install that the CLI's fast path uses.
- Detection of a moved skill looks only at folders named after the skill slug.
- Only GitHub-hosted skills are supported. Well-known (domain) sources and packs are not.
- The skills.sh endpoints used here are undocumented or only partly documented and may change.
