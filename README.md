# secret-commit-guard

Catch API keys, tokens and passwords **before** you commit them.

One hardcoded key pushed to GitHub is enough: bots scan new commits within
minutes, and deleting the file later does not un-leak it — the key stays in
git history until you rotate it. This tool scans your files, or only the
lines you have staged, and blocks the commit if something secret-looking is
in there. Offline, zero dependencies, and it never prints the secret value.

## Install

```bash
pip install git+https://github.com/rahulrawat0/secret-commit-guard
```

Or run it without installing:

```bash
git clone https://github.com/rahulrawat0/secret-commit-guard
cd secret-commit-guard
PYTHONPATH=src python -m secret_commit_guard.cli examples/leaky
```

## Use

```bash
secret-commit-guard .              # scan the current project folder
secret-commit-guard src/ app.py    # scan specific paths
secret-commit-guard --staged       # scan only lines staged in git
secret-commit-guard --json .       # machine-readable output (CI-friendly)
scg .                              # short alias

secret-commit-guard install-hook   # install a git pre-commit hook
```

With the hook installed, every `git commit` first scans the staged lines
and stops if a secret is found. It refuses to overwrite an existing
pre-commit hook it did not create (use `--force` only if you mean it, after
backing yours up). Delete `.git/hooks/pre-commit` to uninstall. Note: if
you have set git's `core.hooksPath`, git looks for hooks there instead of
`.git/hooks`, so move the hook file there.

Exit codes: `0` clean, `1` possible secrets found, `2` bad path / not a
git repository — so it drops straight into CI and pre-commit hooks.

Example output on the bundled leaky example:

```text
$ secret-commit-guard examples/leaky
examples/leaky/config.py:3  [generic-secret-assignment]  possible secret (20 chars, value hidden)
examples/leaky/config.py:4  [database-url-password]  possible secret (14 chars, value hidden)

2 possible secret(s) in 1 file(s). Remove them, move them to environment variables, and rotate any key that was ever committed or shared.
```

And the clean way to write the same code (`examples/clean`) passes:

```text
$ secret-commit-guard examples/clean
Clean: no secrets found in 1 file(s).
```

## What it catches

| Rule | Example shape |
|---|---|
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` headers |
| `aws-access-key` | AWS access key IDs |
| `github-token` | GitHub personal access tokens (classic and fine-grained) |
| `ai-api-key` | `sk-...` style AI provider keys |
| `slack-token` | Slack `xox...` tokens |
| `google-api-key` | Google API keys |
| `jwt` | JSON Web Tokens |
| `database-url-password` | password embedded in a postgres/mysql/mongodb/redis URL |
| `generic-secret-assignment` | `api_key = "..."`, `password = "..."`, `client_secret: "..."` and similar |

Placeholders are ignored (`your-api-key-here`, `changeme`, `${MY_SECRET}`,
`os.environ[...]`), so documentation and templates do not cry wolf.
Binary files, `.git`, `node_modules`, virtualenvs and files over 1 MB are
skipped.

## False positive?

Two ways to allow a line you have checked:

- Add a marker comment on the same line: `# secret-guard: allow`
- Or pass `--allow-file allow.txt` with one allowed substring per line;
  any line containing it is skipped. Keep that file out of the repo if the
  substrings themselves are sensitive.

## Honest limits

- This is a pattern scanner, not a guarantee. A secret in an unusual format,
  split across lines, encoded, or inside a binary file can slip through.
  Treat it as a safety net, not proof that a repo is clean.
- It scans the working tree or the staged diff — not your whole git
  history. If a key was committed in the past, rotate it; removing the
  file is not enough.
- The generic-assignment rule needs quotes around the value, so
  `password=hunter2` in a plain `.env`-style file is only caught if the
  value also matches a provider pattern above. Keep real `.env` files in
  `.gitignore`.
- The pre-commit hook only helps if the tool is installed on that machine
  (`pip install ...` puts `secret-commit-guard` on your PATH).

## Development

```bash
python -m unittest discover -s tests   # 16 tests, no network needed
```

## License

MIT — see [LICENSE](LICENSE).
