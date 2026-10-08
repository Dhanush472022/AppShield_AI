# Git Commit & Push Rule: Always Push to GitHub

When working on tasks, bug fixes, or new features in this repository:

1. **Always Push to GitHub**:
   - After completing code changes and creating a git commit, always immediately push the latest commit(s) to the remote GitHub repository:
     ```bash
     git push origin <current-branch>
     ```
   - Never leave finished work in an unpushed local state.
   - Ensure the active branch is synchronized with `origin/<current-branch>` before concluding any user request.

2. **Pre-Push Verification**:
   - Run linter/typecheck verification (`npx tsc --noEmit` / tests) to ensure the build is unbroken before pushing.
   - Check if documentation (such as `README.md`) requires updates to reflect new functionality or configuration changes.
   - Use clear, conventional commit messages summarizing the changes (e.g., `fix: ...`, `feat: ...`).

3. **Remote Target**:
   - Push to the active remote repository (`origin`) on the currently checked out branch (e.g., `main`).
