import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secret_commit_guard.cli import main
from secret_commit_guard.core import install_hook, scan_paths, scan_staged, scan_text

# Fake secrets are built by concatenation so this repo itself contains no
# literal that a secret scanner would flag.
AWS_KEY = "AKIA" + "Q7ZX9KP2LM8RT4VW"
GH_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
AI_KEY = "sk-" + "proj-" + "Zx9Kp2Lm8Rt4Vw6Ys3Q7Ab5Cd"
GOOGLE_KEY = "AIza" + "SyQ7Zx9Kp2Lm8Rt4Vw6Ys3Q7Ab5Cd1Ef2Gh"
SLACK = "xoxb" + "-1234567890-AbCdEfGhIjKl"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"


def rules(text):
    return [f.rule for f in scan_text(text, "x.py")]


class PatternTests(unittest.TestCase):
    def test_aws_key(self):
        self.assertIn("aws-access-key", rules(f'key = "{AWS_KEY}"'))

    def test_github_token(self):
        self.assertIn("github-token", rules(f"token: {GH_TOKEN}"))

    def test_ai_api_key(self):
        self.assertIn("ai-api-key", rules('client = Client(api_key="' + AI_KEY + '")'))

    def test_google_and_slack_and_jwt(self):
        self.assertIn("google-api-key", rules(GOOGLE_KEY))
        self.assertIn("slack-token", rules(SLACK))
        self.assertIn("jwt", rules(f"Authorization: Bearer {JWT}"))

    def test_private_key_header(self):
        self.assertIn("private-key", rules("-----BEGIN " + "OPENSSH PRIVATE KEY-----"))

    def test_database_url_password(self):
        text = "DATABASE_URL=postgres://app:" + "s3cr3tP4ssw0rd" + "@db.internal:5432/app"
        self.assertIn("database-url-password", rules(text))

    def test_generic_assignment(self):
        self.assertIn("generic-secret-assignment",
                      rules('api_key = "' + "q7Zx9Kp2Lm8Rt4Vw6Ys3" + '"'))

    def test_env_var_usage_is_clean(self):
        text = 'import os\napi_key = os.environ["API_KEY"]\npassword = os.getenv("PW")\n'
        self.assertEqual(rules(text), [])

    def test_placeholders_are_clean(self):
        for text in ('api_key = "your-api-key-here"',
                     'password = "changeme123"',
                     'api_key = "EXAMPLE_KEY_123456"',
                     'secret = "${MY_SECRET}"'):
            self.assertEqual(rules(text), [], text)

    def test_allow_marker_and_allowlist(self):
        line = f'key = "{AWS_KEY}"  # secret-guard: allow'
        self.assertEqual(rules(line), [])
        findings = scan_text(f'key = "{AWS_KEY}"', "x.py", allowlist=["Q7ZX9KP2"])
        self.assertEqual(findings, [])

    def test_value_never_in_finding(self):
        findings = scan_text(f'key = "{AWS_KEY}"', "x.py")
        self.assertTrue(findings)
        self.assertNotIn(AWS_KEY, json.dumps([f.to_dict() for f in findings]))

    def test_line_numbers(self):
        findings = scan_text(f"ok = 1\nkey = '{AWS_KEY}'\n", "x.py")
        self.assertEqual(findings[0].line, 2)


class FileAndGitTests(unittest.TestCase):
    def test_scan_paths_skips_git_and_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(f'key = "{AWS_KEY}"\n')
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text(f'key = "{AWS_KEY}"\n')
            (root / "img.png").write_bytes(b"\x89PNG\x00" + AWS_KEY.encode())
            findings, scanned = scan_paths([str(root)])
            self.assertEqual(len(findings), 1)
            self.assertEqual(scanned, 1)

    def _git(self, repo, *args):
        subprocess.run(["git", "-C", str(repo), *args], check=True,
                       capture_output=True,
                       env={**os.environ, "GIT_AUTHOR_NAME": "t",
                            "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                            "GIT_COMMITTER_EMAIL": "t@t"})

    def test_staged_scan_only_added_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init", "-q")
            (repo / "app.py").write_text("x = 1\n")
            self._git(repo, "add", ".")
            self._git(repo, "commit", "-qm", "init")
            # Unstaged secret must not be reported by --staged.
            (repo / "app.py").write_text(f'x = 1\nkey = "{AWS_KEY}"\n')
            findings, checked = scan_staged(str(repo))
            self.assertEqual((findings, checked), ([], 0))
            self._git(repo, "add", ".")
            findings, checked = scan_staged(str(repo))
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].line, 2)

    def test_install_hook_refuses_foreign_hook(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._git(repo, "init", "-q")
            hook = install_hook(str(repo))
            self.assertIn("secret-commit-guard --staged", hook.read_text())
            self.assertTrue(os.access(hook, os.X_OK))
            hook.write_text("#!/bin/sh\necho mine\n")
            with self.assertRaises(RuntimeError):
                install_hook(str(repo))
            install_hook(str(repo), force=True)
            self.assertIn("secret-commit-guard", hook.read_text())

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            clean = Path(tmp) / "clean.py"
            clean.write_text("x = 1\n")
            leaky = Path(tmp) / "leaky.py"
            leaky.write_text(f'key = "{AWS_KEY}"\n')
            self.assertEqual(main([str(clean)]), 0)
            self.assertEqual(main([str(leaky)]), 1)
            self.assertEqual(main([str(Path(tmp) / "missing")]), 2)
            self.assertEqual(main(["--json", str(clean)]), 0)


if __name__ == "__main__":
    unittest.main()
