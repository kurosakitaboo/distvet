# distvet

Zero-dependency security, hygiene, integrity, metadata, and supply-chain
auditor for Python wheel (`.whl`) and source distribution (`.tar.gz`)
artifacts.

`distvet` inspects built archives using only the Python standard library
(`>=3.11`), flags packaging mistakes and supply-chain risks before release,
compares baseline vs. candidate builds for regressions, and emits reports in
`text`, `json`, `markdown`, or `sarif`.

## Installation

> **Note:** `distvet` is not yet published on PyPI. PyPI publishing via
> [Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OIDC) is
> configured in [`.github/workflows/release.yml`](.github/workflows/release.yml)
> and gated behind the `PYPI_PUBLISH == 'true'` repository variable — see
> [`docs/PUBLISHING.md`](docs/PUBLISHING.md) for the setup steps.

Install directly from GitHub:

```bash
pip install "git+https://github.com/kurosakitaboo/distvet.git"
```

Or install locally in editable mode for development:

```bash
git clone https://github.com/kurosakitaboo/distvet.git
cd distvet
python -m pip install -e ".[dev]" build
```

You can run the CLI as `distvet` or `python -m distvet`.

## CLI Commands

`distvet` provides five commands:

| Command | Purpose |
| --- | --- |
| `distvet check <path...>` | Audit one or more `.whl`/`.tar.gz` files or directories (e.g. `dist/`). |
| `distvet inspect <artifact>` | Display parsed archive summary, metadata headers, wheel tags, and entry details. |
| `distvet diff <baseline> <candidate>` | Compare two artifacts and flag supply-chain risks (`DVDIFF01`–`DVDIFF06`). |
| `distvet rules` | List all built-in audit rules with severities, categories, and remediation hints. |
| `distvet init` | Generate a starter `distvet.toml` policy configuration file. |

Common examples:

```bash
# Audit everything in dist/ and fail on high or critical findings (default)
distvet check dist/

# Write a SARIF report for GitHub Code Scanning
distvet check dist/ --format sarif --output distvet.sarif --fail-on medium

# Emit Markdown suitable for CI job summaries
distvet check dist/ --format markdown

# Use an explicit policy configuration file
distvet check dist/ --config distvet.toml

# Inspect a single built wheel
distvet inspect dist/my_pkg-0.1.0-py3-none-any.whl

# Diff a previous release against a new candidate build
distvet diff old/my_pkg-0.1.0-py3-none-any.whl dist/my_pkg-0.2.0-py3-none-any.whl

# List all rules or bootstrap a config file
distvet rules
distvet init
```

### Output Formats

Supported report formats (`--format`):

- `text` — Human-readable console output.
- `json` — Structured machine-readable report containing summary counts,
  artifact summaries, and findings.
- `markdown` — Summary table and finding list suited for pull request comments
  and `$GITHUB_STEP_SUMMARY`.
- `sarif` — Static Analysis Results Interchange Format for code scanning tools
  such as GitHub Code Scanning.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success; no findings met or exceeded the configured `fail_on` threshold. |
| `1` | Policy failure; one or more findings met or exceeded `fail_on`. |
| `2` | Usage, configuration, or artifact read/parse error. |

## Policy Configuration

`distvet` supports configuration via a standalone `distvet.toml` file or a
`[tool.distvet]` table inside `pyproject.toml`. Below are all policy keys and
their default values:

```toml
# distvet.toml (or wrap under [tool.distvet] in pyproject.toml)
fail_on = "high"                  # info | low | medium | high | critical
ignore_rules = []                 # e.g. ["DV014", "DV016"]
ignore_paths = []                 # glob/path patterns to skip
max_file_bytes = 10485760         # 10 MiB per archive member
max_total_bytes = 104857600       # 100 MiB total uncompressed size
max_entries = 5000                # maximum non-directory entries
max_compression_ratio = 200.0     # compression bomb heuristic threshold
require_license_file = true
require_readme = true
require_requires_python = true
allow_pth = false
allow_native_extensions = true
allow_top_level_packages = []     # exempt names from DV021 shadowing check

[severity_overrides]
# DV015 = "high"
# DV020 = "medium"
```

When using `pyproject.toml`, nest the same keys under `[tool.distvet]` and
`[tool.distvet.severity_overrides]`.

## Audit Rules (`DV001`–`DV025`)

| ID | Default Severity | Category | Description |
| --- | --- | --- | --- |
| `DV001` | `critical` | `security` | Path traversal, absolute/Windows/UNC paths, backslashes, or NUL bytes in archive paths. |
| `DV002` | `high` | `security` | Symlinks, hardlinks, or special device/FIFO archive entries. |
| `DV003` | `critical` | `security` | Leaked sensitive files (`.env`, private keys, credentials, rc files). |
| `DV004` | `critical` | `security` | Secret/token patterns detected inside archive content (matches are redacted). |
| `DV005` | `high` | `security` | Executable `.pth` startup hook file (escalated to `critical` if it contains `import`/`exec`/`eval`). |
| `DV006` | `high` | `security` | Compression bomb or extreme compression ratio. |
| `DV007` | `high` | `packaging` | Missing `.dist-info`, `METADATA`, or `WHEEL` (wheel). |
| `DV008` | `high` | `integrity` | Missing/invalid `RECORD`, hash/size mismatches, unlisted/missing files, or weak hashes (wheel). |
| `DV009` | `medium` | `integrity` | Duplicate archive paths or case-insensitive path collisions. |
| `DV010` | `medium` | `hygiene` | Stray bytecode, cache, or junk files (`__pycache__`, `*.pyc`, `.DS_Store`, etc.). |
| `DV011` | `medium` | `hygiene` | VCS or CI metadata leaked (`.git`, `.hg`, `.svn`; `.gitignore`/`.github` in wheel). |
| `DV012` | `medium` | `hygiene` | Test or benchmark files packaged inside a wheel. |
| `DV013` | `high` | `metadata` | Missing `Name` or `Version` in distribution metadata. |
| `DV014` | `low` | `metadata` | Missing `Requires-Python` metadata field. |
| `DV015` | `medium` | `metadata` | Missing license file. |
| `DV016` | `low` | `metadata` | Missing README / description. |
| `DV017` | `low` | `metadata` | Missing `Summary`, license field/classifier, or `Project-URL`. |
| `DV018` | `medium` | `size` | Single file exceeds `max_file_bytes`. |
| `DV019` | `medium` | `size` | Total uncompressed size exceeds `max_total_bytes` or entry count exceeds `max_entries`. |
| `DV020` | `info` | `binary` | Native binary/extension detected (`high` when `allow_native_extensions = false`). |
| `DV021` | `low` | `hygiene` | Generic or shadowing top-level package name in wheel. |
| `DV022` | `low` | `security` | World-writable or setuid/setgid POSIX file modes. |
| `DV023` | `medium` | `metadata` | Placeholder/malformed version or missing wheel `Tag`. |
| `DV024` | `high` | `packaging` | Missing `PKG-INFO`, build manifest, or single root directory (sdist). |
| `DV025` | `medium` | `integrity` | Archive parse warnings or control characters in archive paths. |

## Diff Risk Codes (`DVDIFF01`–`DVDIFF06`)

When comparing a baseline artifact to a candidate artifact with `distvet diff`,
the following supply-chain and packaging risk codes are reported:

| ID | Description |
| --- | --- |
| `DVDIFF01` | New `.pth` startup hook file introduced. |
| `DVDIFF02` | New native binary or compiled extension introduced. |
| `DVDIFF03` | New credential or key file introduced. |
| `DVDIFF04` | New script or executable file introduced. |
| `DVDIFF05` | Transition from `purelib` (`Root-Is-Purelib: true`) to non-`purelib`. |
| `DVDIFF06` | Uncompressed size growth greater than 50% and greater than 1 MiB. |

## GitHub Action

Use the composite action in [`action.yml`](action.yml) after building your
distributions:

```yaml
- name: Build distributions
  run: python -m build

- name: Audit distributions with distvet
  uses: kurosakitaboo/distvet@v0.1.0
  with:
    path: dist/
    format: markdown
    fail-on: high
```

### Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `dist/` | Artifact file or directory path to audit. |
| `format` | `text` | Output format (`text`, `json`, `markdown`, `sarif`). |
| `fail-on` | `high` | Minimum severity threshold to fail (`info`, `low`, `medium`, `high`, `critical`, or `never`). |
| `config` | `""` | Optional path to `distvet.toml` or `pyproject.toml`. |
| `output` | `""` | Optional file path to write the rendered report. |
| `python-version` | `"3.12"` | Python version to configure (`>=3.11`). |
| `write-step-summary` | `"true"` | Append Markdown output to `$GITHUB_STEP_SUMMARY` when `format` is `markdown`. |

### Action Outputs

| Output | Description |
| --- | --- |
| `exit-code` | Exit code returned by `distvet check`. |
| `report-path` | Written report file path when `output` is set. |

To upload findings to GitHub Code Scanning, run with `format: sarif` and
`output: distvet.sarif`, then pass `distvet.sarif` to
`github/codeql-action/upload-sarif@v3`.

## Pre-commit Hook

Add `distvet` to `.pre-commit-config.yaml` to audit staged `*.whl` and
`*.tar.gz` files:

```yaml
repos:
  - repo: https://github.com/kurosakitaboo/distvet
    rev: v0.1.0
    hooks:
      - id: distvet
```

## Contributing & Governance

- [docs/PUBLISHING.md](docs/PUBLISHING.md) — PyPI Trusted Publishing and GitHub Actions Marketplace guide
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, checks, and PR process
- [SECURITY.md](SECURITY.md) — Reporting vulnerabilities privately via GitHub Security Advisories
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Contributor Covenant v2.1
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [LICENSE](LICENSE) — MIT License (`Copyright (c) 2026 kurosakitaboo`)
