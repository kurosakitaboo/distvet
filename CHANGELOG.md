# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Step-by-step PyPI Trusted Publishing and GitHub Actions Marketplace guide in
  [`docs/PUBLISHING.md`](docs/PUBLISHING.md).

### Changed

- Upgraded GitHub Actions workflows and composite action to Node.js 24 major
  versions (`actions/checkout@v7`, `actions/setup-python@v7`,
  `actions/upload-artifact@v7`, `actions/download-artifact@v8`,
  `softprops/action-gh-release@v3`).
- Documented `never` as an accepted value for the `fail-on` input in
  `action.yml` and `README.md`.
- Pinned example snippets in `README.md` to release tag `v0.1.0`.

## [0.1.0] - 2026-12-29

### Added

- Zero-dependency Python package (`requires-python = ">=3.11"`) for auditing
  wheel (`.whl`) and sdist (`.tar.gz`) distribution artifacts.
- Five CLI commands: `check`, `inspect`, `diff`, `rules`, and `init` (also
  runnable via `python -m distvet`).
- Four report output formats: `text`, `json`, `markdown`, and `sarif`.
- Policy configuration support via `distvet.toml` or `[tool.distvet]` in
  `pyproject.toml` (thresholds, ignored rules/paths, severity overrides,
  size/entry limits, metadata toggles, `.pth`/native extension toggles, and
  allowed top-level packages).
- 25 audit rules (`DV001`–`DV025`) spanning security, packaging, integrity,
  hygiene, metadata, size, and binary checks:
  - Security: `DV001`–`DV006`, `DV022`
  - Packaging: `DV007`, `DV024`
  - Integrity: `DV008`, `DV009`, `DV025`
  - Hygiene: `DV010`–`DV012`, `DV021`
  - Metadata: `DV013`–`DV017`, `DV023`
  - Size: `DV018`, `DV019`
  - Binary: `DV020`
- Artifact diffing between baseline and candidate distributions with six
  supply-chain risk codes (`DVDIFF01`–`DVDIFF06`).
- Redacted secret/token content scanning (`DV004`).
- Composite GitHub Action (`action.yml`) with optional `$GITHUB_STEP_SUMMARY`
  reporting.
- Pre-commit hook definition (`.pre-commit-hooks.yaml`) for `*.whl` and
  `*.tar.gz` files.
- GitHub Actions CI (`ci.yml`) across Python 3.11–3.13 and tag-triggered
  release workflow (`release.yml`) with gated PyPI Trusted Publishing.
- Open-source governance files (`LICENSE`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SECURITY.md`), issue/PR templates, and Dependabot
  configuration.
