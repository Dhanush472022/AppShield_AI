# Project Guidelines & Rules

## 1. Git Commit & Push Rule
- **Always Push to GitHub**: Whenever you make and commit changes to the codebase, immediately push the latest commit to the remote GitHub repository (`git push origin <current-branch>`).
- Do not leave commits sitting only in the local git history. Ensure the local branch is up to date with `origin/<current-branch>`.
- Before pushing, always run linting / type-checking (`npx tsc --noEmit`) to verify there are no broken builds or regressions.

## 2. Documentation Sync Rule
- Review if new features, command modifications, configuration variables, API endpoints, or UI behavior changes affect the project's documentation.
- Proactively synchronize and update `README.md` to reflect the latest state of the project before staging or committing code.
