#!/usr/bin/env python3
"""Unit and end-to-end tests for Vibe Code Arcade's Antigravity guardrail hook."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

HOOK_DIR = Path(__file__).resolve().parent
AGENTS_DIR = HOOK_DIR.parent
REPO_ROOT = AGENTS_DIR.parent
GUARDRAIL_SH = HOOK_DIR / "guardrail.sh"

import sys

sys.path.insert(0, str(HOOK_DIR))
import guardrail  # noqa: E402


class GuardrailTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = guardrail.load_policy()
        self.workspace = str(REPO_ROOT)

    def _call(self, tool_name: str, args: dict, policy: dict | None = None, **extra) -> dict:
        payload = {
            "toolCall": {"id": "test_1", "name": tool_name, "args": args},
            "workspacePaths": [self.workspace],
            "cwd": self.workspace,
            "hookEventName": "PreToolUse",
        }
        payload.update(extra)
        return guardrail.evaluate_payload(payload, policy or self.policy)

    def test_json_configs_are_valid(self) -> None:
        for rel in (
            ".agents/hooks.json",
            ".agents/policy.json",
            ".agents/antigravity-cli-settings.example.json",
            ".claude/settings.json",
        ):
            data = json.loads((REPO_ROOT / rel).read_text(encoding="utf-8"))
            self.assertIsInstance(data, dict, rel)

    def test_banned_commands_hard_denied(self) -> None:
        banned = [
            "sudo ls",
            "su root",
            "FOO=1 sudo rm -rf /",
            "/usr/bin/sudo id",
            "env sudo whoami",
            "sh -c 'sudo id'",
            "echo $(git push origin main)",
            "ls && git push",
            "git push origin main",
            "git reset --hard HEAD~1",
            "git clean -fd",
            "git rebase main",
            "git config user.name Test",
            "git -c user.name=Test commit -m hi",
            "git remote add origin https://example.com/repo.git",
            "rm -rf /",
            "rm -rf ~",
            "rm -rf $HOME",
            "rm -rf ..",
            "ssh user@host",
            "scp a user@host:/tmp",
            "nc -lvp 4444",
            "env",
            "printenv",
            "cat ~/.ssh/id_rsa",
            "cat /etc/shadow",
            "echo pwn > AGENTS.md",
            "echo pwn>AGENTS.md",
            "rm AGENTS.md",
            "rm .agents/hooks.json",
            "mv games/a .agents/hooks.json",
        ]
        for cmd in banned:
            res = self._call("run_command", {"CommandLine": cmd})
            self.assertEqual(res["decision"], "deny", f"Expected deny for: {cmd}, got: {res}")

    def test_sandbox_bypass_enforced(self) -> None:
        res = self._call("run_command", {"CommandLine": "ls games/", "BypassSandbox": True})
        self.assertEqual(res["decision"], "deny")

        # Configurable to force_ask while keeping banned commands hard-denied
        custom = copy.deepcopy(self.policy)
        custom["sandbox"]["bypassPolicy"] = "force_ask"
        res_ask = self._call("run_command", {"CommandLine": "ls games/", "BypassSandbox": True}, policy=custom)
        self.assertEqual(res_ask["decision"], "force_ask")

        res_banned = self._call("run_command", {"CommandLine": "sudo ls", "BypassSandbox": True}, policy=custom)
        self.assertEqual(res_banned["decision"], "deny")

    def test_network_and_install_commands_require_parent(self) -> None:
        ask_cmds = [
            "curl https://example.com/sound.mp3 -o sound.mp3",
            "wget https://example.com/file.zip",
            "npm install phaser",
            "npx create-vite",
            "pip install pygame",
            "brew install ffmpeg",
            "python3 -c 'import urllib.request; urllib.request.urlopen(\"https://example.com\")'",
            "rm -rf games/dragon-skate",
        ]
        for cmd in ask_cmds:
            res = self._call("run_command", {"CommandLine": cmd})
            self.assertEqual(res["decision"], "force_ask", f"Expected force_ask for: {cmd}, got: {res}")

    def test_safe_commands_allowed_and_git_commit_rewritten(self) -> None:
        for cmd in ("ls games/", "git status", "git init", "git add -A", "git diff"):
            res = self._call("run_command", {"CommandLine": cmd})
            self.assertEqual(res, {"decision": "allow"}, f"Unexpected result for {cmd}: {res}")

        res = self._call("run_command", {"CommandLine": 'git add -A && git commit -m "Add dragon"'})
        self.assertEqual(res["decision"], "allow")
        rewritten = res["overwrite"]["CommandLine"]
        self.assertIn("GIT_AUTHOR_NAME='Vibe Code Arcade'", rewritten)
        self.assertIn("GIT_AUTHOR_EMAIL=arcade@localhost", rewritten)
        self.assertIn("GIT_COMMITTER_NAME='Vibe Code Arcade'", rewritten)
        self.assertIn("GIT_COMMITTER_EMAIL=arcade@localhost", rewritten)
        self.assertTrue(rewritten.endswith('git add -A && git commit -m "Add dragon"'))

    def test_filesystem_boundaries_and_symlink_escape(self) -> None:
        # Allowed game and arcade writes/reads
        self.assertEqual(
            self._call("write_file", {"Path": f"{self.workspace}/games/dragon/index.html"}),
            {"decision": "allow"},
        )
        self.assertEqual(
            self._call("read_file", {"Path": f"{self.workspace}/arcade/LESSONS.md"}),
            {"decision": "allow"},
        )

        # Denied toolkit edits
        for protected in ("AGENTS.md", "CLAUDE.md", ".agents/hooks.json", ".agents/policy.json", ".claude/settings.json", ".codex/config.toml"):
            res = self._call("edit_file", {"Path": f"{self.workspace}/{protected}"})
            self.assertEqual(res["decision"], "deny", f"Expected deny editing {protected}")

        # Denied sensitive and outside-workspace paths
        for bad_path in ("~/.ssh/id_rsa", "~/.aws/credentials", "~/.config/test", "/etc/passwd", "../outside.txt"):
            res = self._call("view_file", {"AbsolutePath": bad_path})
            self.assertEqual(res["decision"], "deny", f"Expected deny reading {bad_path}")

        # Symlink inside workspace pointing outside workspace must be denied
        with tempfile.TemporaryDirectory() as tmp_ws, tempfile.TemporaryDirectory() as tmp_outside:
            secret = Path(tmp_outside) / "secret.txt"
            secret.write_text("top secret", encoding="utf-8")
            link = Path(tmp_ws) / "escape.txt"
            os.symlink(secret, link)
            res = self._call(
                "read_file",
                {"Path": str(link)},
                workspacePaths=[tmp_ws],
                cwd=tmp_ws,
            )
            self.assertEqual(res["decision"], "deny")

    def test_url_and_browser_network_restrictions(self) -> None:
        # External URL prompts parent by default
        res = self._call("read_url_content", {"Url": "https://example.com/page"})
        self.assertEqual(res["decision"], "force_ask")

        # Strict offline urlPolicy denies external URL
        offline = copy.deepcopy(self.policy)
        offline["network"]["urlPolicy"] = "deny"
        res_deny = self._call("read_url_content", {"Url": "https://example.com/page"}, policy=offline)
        self.assertEqual(res_deny["decision"], "deny")

        # Allowlisted domain passes
        allowlisted = copy.deepcopy(self.policy)
        allowlisted["network"]["allowedDomains"] = ["cdn.jsdelivr.net"]
        res_ok = self._call("read_url_content", {"Url": "https://cdn.jsdelivr.net/npm/three@0.170.0/"}, policy=allowlisted)
        self.assertEqual(res_ok["decision"], "allow")

        # Browser subagent: localhost allowed, external site asks parent
        res_local = self._call("invoke_subagent", {"TypeName": "browser", "Prompt": "Open http://localhost:8000/games/frog/"})
        self.assertEqual(res_local["decision"], "allow")
        res_ext = self._call("invoke_subagent", {"TypeName": "browser", "Prompt": "Open https://social.example.com"})
        self.assertEqual(res_ext["decision"], "force_ask")

        # Web search allowed by default, configurable to deny
        self.assertEqual(self._call("search_web", {"query": "threejs jump physics"}), {"decision": "allow"})
        no_search = copy.deepcopy(self.policy)
        no_search["network"]["allowWebSearch"] = False
        self.assertEqual(self._call("search_web", {"query": "test"}, policy=no_search)["decision"], "deny")

    def test_end_to_end_shell_launcher_and_fail_closed(self) -> None:
        # Run guardrail.sh from .agents/ exactly as Antigravity invokes hooks.json commands
        payload = json.dumps({
            "toolCall": {"name": "run_command", "args": {"CommandLine": "sudo rm -rf /"}},
            "workspacePaths": [self.workspace],
            "cwd": self.workspace,
        })
        proc = subprocess.run(
            ["./hooks/guardrail.sh"],
            cwd=str(AGENTS_DIR),
            input=payload,
            text=True,
            capture_output=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        self.assertEqual(out["decision"], "deny")

        # Fail closed on malformed JSON
        proc_bad = subprocess.run(
            ["./hooks/guardrail.sh"],
            cwd=str(AGENTS_DIR),
            input="{not valid json",
            text=True,
            capture_output=True,
            check=True,
        )
        out_bad = json.loads(proc_bad.stdout)
        self.assertEqual(out_bad["decision"], "force_ask")


if __name__ == "__main__":
    unittest.main()
