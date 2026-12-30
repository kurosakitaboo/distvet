## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature or audit rule
- [ ] Documentation / governance update
- [ ] CI / workflow / action change
- [ ] Refactor or test improvement

## Related Issue

<!-- Reference any related issue (e.g. Fixes #12). -->

## Checklist

- [ ] `ruff check .` passes with no errors
- [ ] `mypy` passes in strict mode
- [ ] `pytest` passes (new tests added for behavior changes)
- [ ] `python -m build` succeeds and `distvet check dist/ --fail-on high` passes
- [ ] Documentation (`README.md`, `CHANGELOG.md`, etc.) updated if CLI, config, or rules changed
- [ ] No real secrets, tokens, or credentials added (including in test fixtures)
