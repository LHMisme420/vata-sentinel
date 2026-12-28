# Contributing to VATA Sentinel

Thanks for helping. Bug reports, documentation fixes, new integrations and code changes are all welcome.

## Before you start

- Search existing issues first.
- For a new feature or a change to a report format, open an issue describing the problem before writing code.
- Report security vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone https://github.com/LHMisme420/vata-sentinel.git
cd vata-sentinel
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -e ".[dev,platform]"
python3 -m pytest
```

## Making a change

1. Create a branch from `main`.
2. For a new check or rule, add fixtures first: at least one case that should trigger and one that should not.
3. Keep each pull request focused on one change.
4. Add or update tests and documentation.
5. Add an entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
6. Run the test suite before opening the pull request.

## Project rules

- Checks fail closed. Missing or unverifiable evidence is `NOT_ESTABLISHED`, never `SUPPORTED`.
- Investigation and verification code stays read-only.
- Never commit real credentials, tokens, private keys or customer data. Generate test keys inside the test.
- Use reserved example names in fixtures and docs, such as `example.com`, `example.org` and `*.test`.
- Tests must not contact external services.
- Do not change an existing test only to make it pass. If behavior changes on purpose, say so in the pull request.

## Pull requests

Describe what changed, why, and how you tested it. CI runs the test suite on Python 3.11 and 3.13.

By contributing, you agree that your contribution is licensed under the [MIT License](LICENSE).
