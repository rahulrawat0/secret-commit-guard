"""Command line interface for secret-commit-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import install_hook, scan_paths, scan_staged


def _load_allowlist(path):
    if not path:
        return []
    lines = Path(path).read_text(errors="replace").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] == "install-hook":
        parser = argparse.ArgumentParser(
            prog="secret-commit-guard install-hook",
            description="Install a git pre-commit hook that scans staged lines.")
        parser.add_argument("repo", nargs="?", default=".",
                            help="git repository folder (default: current folder)")
        parser.add_argument("--force", action="store_true",
                            help="replace an existing pre-commit hook")
        args = parser.parse_args(argv[1:])
        try:
            hook = install_hook(args.repo, force=args.force)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Installed pre-commit hook: {hook}")
        print("Every commit now scans staged lines first. "
              "Delete that file to uninstall.")
        return 0

    parser = argparse.ArgumentParser(
        prog="secret-commit-guard",
        description="Catch API keys, tokens and passwords before you commit them. "
                    "Offline, zero dependencies, secret values are never printed.")
    parser.add_argument("paths", nargs="*", default=["."],
                        help="files or folders to scan (default: current folder)")
    parser.add_argument("--staged", action="store_true",
                        help="scan only lines added in git's staging area "
                             "(paths[0] may name the repository)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output")
    parser.add_argument("--allow-file", metavar="FILE",
                        help="file with one allowed substring per line "
                             "(lines containing it are skipped)")
    args = parser.parse_args(argv)

    try:
        allowlist = _load_allowlist(args.allow_file)
    except OSError as exc:
        print(f"error: cannot read allow file: {exc}", file=sys.stderr)
        return 2

    try:
        if args.staged:
            repo = args.paths[0] if args.paths else "."
            findings, checked = scan_staged(repo, allowlist)
            unit = f"{checked} staged line(s)"
        else:
            findings, checked = scan_paths(args.paths or ["."], allowlist)
            unit = f"{checked} file(s)"
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps({
            "checked": unit,
            "findings": [f.to_dict() for f in findings],
        }, indent=2))
    else:
        for f in findings:
            print(f"{f.file}:{f.line}  [{f.rule}]  {f.detail}")
        if findings:
            print(f"\n{len(findings)} possible secret(s) in {unit}. "
                  "Remove them, move them to environment variables, and "
                  "rotate any key that was ever committed or shared.")
        else:
            print(f"Clean: no secrets found in {unit}.")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
