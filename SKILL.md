---
name: secret-commit-guard
description: Scan a project or git's staged lines for API keys, tokens and passwords before committing. Use before any commit/push, when the user pastes a key into code, or when setting up a new repo's pre-commit hook.
---

# Check for secrets before committing

1. Run `secret-commit-guard --staged` in the repo (install: `pip install git+https://github.com/rahulrawat0/secret-commit-guard`), or `secret-commit-guard .` for a full folder scan.
2. If it exits 1, remove each flagged value from the code and read it from an environment variable instead. Never paste the flagged value into chat, commits or issues.
3. If a flagged key was ever committed or shared, tell the user to rotate it — deleting the file does not remove it from git history.
4. For a checked false positive, add `# secret-guard: allow` on that line rather than disabling the scan.
5. Re-run until it exits 0, then commit. Offer `secret-commit-guard install-hook` so future commits are checked automatically.
