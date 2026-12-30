# Publishing Guide

This guide covers publishing `distvet` to **PyPI** (via OIDC Trusted Publishing)
and listing the composite action on the **GitHub Actions Marketplace**.

## 1. Publish to PyPI (Trusted Publishing)

[`.github/workflows/release.yml`](../.github/workflows/release.yml) is already
configured with a `publish-pypi` job that runs `pypa/gh-action-pypi-publish`
using GitHub OIDC (`id-token: write`). No long-lived API tokens are required.

### Step A — Create the GitHub Environment

1. Open **Repository → Settings → Environments → New environment**.
2. Name the environment `pypi` (exact match for `environment: pypi` in
   `release.yml`).
3. *(Recommended)* Enable **Required reviewers** or restrict deployment tags to
   `v*`.

### Step B — Register the Pending Publisher on PyPI

1. Sign in to [pypi.org](https://pypi.org/) (and enable 2FA if not already enabled).
2. Go to **Account settings → Publishing → Add a new pending publisher**.
3. Enter these exact values:

| Field | Value |
| --- | --- |
| PyPI Project Name | `distvet` |
| Owner | `kurosakitaboo` |
| Repository name | `distvet` |
| Workflow name | `release.yml` |
| Environment name | `pypi` |

4. Save the pending publisher.

*(Optional)* Repeat the same steps on [test.pypi.org](https://test.pypi.org/)
first to dry-run the release metadata and installation flow before publishing to
production PyPI.

### Step C — Enable the Workflow Gate & Cut a Release

1. Open **Repository → Settings → Secrets and variables → Actions → Variables**.
2. Add a repository variable:
   - Name: `PYPI_PUBLISH`
   - Value: `true`
3. Bump `version` in `pyproject.toml`, `src/distvet/__init__.py`, and
   `CHANGELOG.md` (and update `README.md` installation instructions once the
   PyPI project is live).
4. Commit, tag, and push:

```bash
git tag -a v0.1.1 -m "distvet v0.1.1"
git push origin main v0.1.1
```

5. Once the `publish-pypi` job completes, verify installation in a clean
   environment:

```bash
pipx install distvet
distvet --version
```

## 2. Publish to GitHub Actions Marketplace

[`action.yml`](../action.yml) already includes Marketplace `branding:` metadata
(`icon: shield`, `color: blue`).

1. Open **Releases** on GitHub and click **Draft a new release** (or edit an
   existing release such as `v0.1.0`).
2. Review the action metadata notice at the top of the release form.
3. Check **Publish this Action to the GitHub Marketplace**.
4. Choose categories (for example, **Security** and **Code quality**).
5. Publish the release.

Users can then reference the pinned release directly:

```yaml
- uses: kurosakitaboo/distvet@v0.1.0
  with:
    path: dist/
    format: markdown
    fail-on: high
```
