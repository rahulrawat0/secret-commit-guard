"""Core scanning logic for secret-commit-guard.

Offline, zero dependencies, read-only (except the explicit install-hook
command). Findings never contain the secret value itself.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".next"}
SKIP_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
             ".gz", ".tar", ".exe", ".dll", ".so", ".dylib", ".class", ".pyc",
             ".woff", ".woff2", ".mp3", ".mp4", ".mov"}
MAX_FILE_BYTES = 1_000_000
ALLOW_MARKER = "secret-guard: allow"

# Values that look like placeholders are not secrets.
PLACEHOLDER_HINTS = (
    "example", "your-", "your_", "your ", "xxx", "changeme", "change-me",
    "placeholder", "redacted", "dummy", "sample", "test-", "test_",
    "todo", "insert", "<", "${", "{{", "os.environ", "getenv", "none",
    "null", "undefined", "demo", "fake", "not-a-real", "0123456789",
)

# (rule name, pattern, group holding the secret value or None for whole match)
PATTERNS = [
    ("private-key",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"), None),
    ("aws-access-key",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("github-token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"), None),
    ("github-token",
     re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), None),
    ("ai-api-key",
     re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b"), None),
    ("slack-token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), None),
    ("google-api-key",
     re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), None),
    ("jwt",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), None),
    ("database-url-password",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://"
                r"[^:\s/]+:([^@\s/]{4,})@"), 1),
    ("generic-secret-assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|password|passwd|auth[_-]?token|"
                r"access[_-]?token|client[_-]?secret)\b\s*[:=]\s*"
                r"[\"']([^\"'\s]{8,})[\"']"), 1),
]


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    detail: str  # never contains the secret value

    def to_dict(self):
        return asdict(self)


def _is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(hint in low for hint in PLACEHOLDER_HINTS)


def scan_line(text: str, filename: str, lineno: int, allowlist=()):
    """Return findings for one line of text."""
    if ALLOW_MARKER in text:
        return []
    for allowed in allowlist:
        if allowed and allowed in text:
            return []
    findings = []
    seen_rules = set()
    for rule, pattern, group in PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(group) if group else match.group(0)
            if _is_placeholder(value):
                continue
            if rule in seen_rules:
                continue
            seen_rules.add(rule)
            findings.append(Finding(
                file=filename, line=lineno, rule=rule,
                detail=f"possible secret ({len(value)} chars, value hidden)",
            ))
    return findings


def scan_text(text: str, filename: str, allowlist=()):
    findings = []
    for i, line in enumerate(text.splitlines(), start=1):
        findings.extend(scan_line(line, filename, i, allowlist))
    return findings


def _iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            yield Path(dirpath) / name


def scan_paths(paths, allowlist=()):
    """Scan files/folders. Returns (findings, files_scanned)."""
    findings, scanned = [], 0
    for raw in paths:
        root = Path(raw)
        if not root.exists():
            raise FileNotFoundError(f"path not found: {raw}")
        for path in _iter_files(root):
            if path.suffix.lower() in SKIP_EXTS:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192]:
                continue  # binary
            scanned += 1
            text = data.decode("utf-8", errors="replace")
            findings.extend(scan_text(text, str(path), allowlist))
    return findings, scanned


def scan_staged(repo: str = ".", allowlist=()):
    """Scan only the lines added in `git diff --cached`.

    Returns (findings, added_lines_checked). Raises RuntimeError if git
    fails (not a repo, git missing, ...).
    """
    try:
        proc = subprocess.run(
            ["git", "-C", repo, "diff", "--cached", "--unified=0",
             "--no-color", "--diff-filter=ACM"],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"could not run git: {exc}") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            "git diff --cached failed (is this a git repository?): "
            + proc.stderr.strip()[:200])

    findings, checked = [], 0
    current_file, next_lineno = None, None
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("@@"):
            m = re.search(r"\+(\d+)", line)
            next_lineno = int(m.group(1)) if m else None
        elif line.startswith("+") and not line.startswith("+++"):
            if current_file and next_lineno is not None:
                checked += 1
                findings.extend(scan_line(
                    line[1:], current_file, next_lineno, allowlist))
                next_lineno += 1
    return findings, checked


HOOK_SCRIPT = "#!/bin/sh\n# Installed by secret-commit-guard. Remove this file to uninstall.\nexec secret-commit-guard --staged\n"


def install_hook(repo: str = ".", force: bool = False) -> Path:
    """Install a pre-commit hook. Refuses to overwrite a foreign hook
    unless force=True. Returns the hook path."""
    dot_git = Path(repo) / ".git"
    if dot_git.is_dir():
        git_dir = dot_git
    else:
        # Worktree/submodule (.git is a file) or repo is a subfolder:
        # ask git where the real git directory is.
        try:
            proc = subprocess.run(
                ["git", "-C", repo, "rev-parse", "--git-dir"],
                capture_output=True, text=True, timeout=30)
        except OSError as exc:
            raise RuntimeError(f"could not run git: {exc}") from exc
        if proc.returncode != 0:
            raise RuntimeError("not a git repository: " + repo)
        git_dir = Path(proc.stdout.strip())
        if not git_dir.is_absolute():
            git_dir = Path(repo) / git_dir
    # Note: if core.hooksPath is set, git looks there instead of
    # <git-dir>/hooks; the README calls this out.
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook = hooks_dir / "pre-commit"
    if hook.exists():
        existing = hook.read_text(errors="replace")
        if "secret-commit-guard" not in existing and not force:
            raise RuntimeError(
                f"{hook} already exists and was not created by this tool; "
                "re-run with --force to replace it (back it up first)")
    hook.write_text(HOOK_SCRIPT)
    hook.chmod(0o755)
    return hook
