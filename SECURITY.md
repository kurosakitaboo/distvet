# Security Policy

## Supported Versions

Security fixes are applied to the latest release on `main`:

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |
| `< 0.1` | No        |

## Reporting a Vulnerability

Please do **not** report security vulnerabilities through public GitHub issues,
discussions, or pull requests.

Instead, open a private **GitHub Security Advisory**:

<https://github.com/kurosakitaboo/distvet/security/advisories/new>

When submitting a report, please include:

- A clear description of the vulnerability and its potential impact.
- Steps to reproduce or a minimal proof-of-concept archive/script (avoid
  including real secrets or credentials).
- The `distvet` version, Python version, and operating system.
- Any suggested mitigation or fix, if known.

## What to Expect

`distvet` is maintained on a best-effort basis. After you submit an advisory:

1. The maintainer will acknowledge receipt and triage the report as promptly as
   possible.
2. Once validated, a fix and regression test will be developed privately and
   released with appropriate credit (unless you prefer to remain anonymous).
3. If the issue is determined not to be a vulnerability (for example, an
   intentional policy heuristic trade-off), we will explain why in the advisory
   thread.

## Scope

Security issues of particular interest include:

- Archive parsing hazards (path traversal, symlink handling, denial of service
  via decompression bombs, memory exhaustion, or malformed tar/zip inputs).
- Bypassing security rules (`DV001`–`DV006`, `DV008`, `DV025`) or diff risk
  checks (`DVDIFF01`–`DVDIFF06`) using crafted wheel or sdist archives.
- Unredacted secret leakage in `DV004` findings or rendered reports.
- Command injection or privilege escalation in `action.yml` or repository
  GitHub Actions workflows.
