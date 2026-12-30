# Contributing to distvet

Thank you for your interest in contributing to `distvet`! Please read this
guide and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening an issue or
pull request.

## Development Setup

`distvet` has **zero runtime dependencies** and requires Python 3.11 or newer.

1. Fork and clone the repository:

   ```bash
   git clone https://github.com/kurosakitaboo/distvet.git
   cd distvet
   ```

2. Create a virtual environment and install in editable mode with dev tools:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install --upgrade pip
   python -m pip install -e ".[dev]" build
   ```

## Running Checks

Before opening a pull request, run the same checks enforced in CI:

```bash
ruff check .
mypy
pytest
python -m build
distvet check dist/ --fail-on high
```

Code conventions:

- Keep runtime code strictly standard-library only (no third-party runtime
  dependencies in `pyproject.toml`).
- Maintain full type annotations compatible with `mypy` strict mode (`target-version = "py311"`).
- Follow `ruff` rules configured in `pyproject.toml` (`line-length = 100`).
- Never commit real API keys, tokens, or private keys—even in test fixtures.
  Construct synthetic secret-like patterns programmatically at test time when
  testing `DV004`.

## Adding or Updating Rules

When proposing a new rule or changing an existing rule's severity/behavior:

1. Check the existing rules with `distvet rules` and ensure there is no overlap.
2. Add or update the rule specification, check logic, and remediation guidance.
3. Add unit tests covering both triggering cases (true positives) and clean
   artifacts (false-positive resistance), for wheels and/or sdists as applicable.
4. Update `README.md` (rule table and counts if changed) and `CHANGELOG.md`.

## Reporting Bugs & Suggesting Features

- For bugs, use the [Bug Report template](.github/ISSUE_TEMPLATE/bug_report.yml).
- For features or new rule ideas, use the
  [Feature Request template](.github/ISSUE_TEMPLATE/feature_request.yml).
- For security vulnerabilities, do **not** open a public issue—follow
  [SECURITY.md](SECURITY.md) to submit a private GitHub Security Advisory.

## Pull Request Process

1. Create a focused branch from `main`.
2. Keep changes scoped and include tests for behavior changes.
3. Complete the checklist in [PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md).
4. Ensure CI passes across Python 3.11, 3.12, and 3.13.
