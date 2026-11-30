#!/usr/bin/env python3
"""Vibe Code Arcade PreToolUse guardrail hook for Google Antigravity.

Enforces parity with .claude/settings.json via .agents/policy.json:
  - env: injects anonymous Vibe Code Arcade git identity on git commit
  - permissions.blockReadsOutsideWorkingDirectories + Read deny (~/.ssh, ~/.aws, ~/.config)
  - permissions.deny commands (sudo, su, rm -rf /, rm -rf ~, git push, git reset --hard, git clean, git rebase)
  - sandbox.allowUnsandboxedCommands=false: blocks BypassSandbox=true

Only restricts: passing checks always return {"decision": "allow"} (never "auto_approve")
so Antigravity's own sandbox and permission presets stay in full effect.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any


AGENTS_DIR = Path(__file__).resolve().parent.parent
ARCADE_ROOT = AGENTS_DIR.parent
POLICY_PATH = AGENTS_DIR / "policy.json"

FILE_TOOLS = {
    "view_file",
    "read_file",
    "write_to_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "edit_file",
    "list_dir",
    "find_by_name",
    "grep_search",
}

TRANSPARENT_WRAPPERS = {"command", "builtin", "nohup", "nice", "time", "exec"}
SHELL_EXECUTORS = {"sh", "bash", "zsh", "dash", "ksh"}
GIT_FLAGS_WITH_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}


def respond(decision: str, reason: str | None = None, overwrite: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"decision": decision}
    if reason:
        out["reason"] = reason
    if overwrite:
        out["overwrite"] = overwrite
    return out


def load_policy() -> dict[str, Any]:
    with POLICY_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def realpath_str(path: str | Path) -> str:
    return os.path.realpath(os.path.expanduser(str(path)))


def get_workspace_roots(payload: dict[str, Any]) -> list[str]:
    roots = [realpath_str(p) for p in (payload.get("workspacePaths") or []) if isinstance(p, str) and p.strip()]
    return roots or [realpath_str(ARCADE_ROOT)]


def is_within_any(target: str, roots: list[str]) -> bool:
    for root in roots:
        try:
            if os.path.commonpath([target, root]) == root:
                return True
        except ValueError:
            continue
    return False


def resolve_path(raw_path: str, cwd: str, workspace_roots: list[str]) -> str:
    expanded = os.path.expanduser(raw_path)
    if os.path.isabs(expanded):
        return os.path.realpath(expanded)
    return os.path.realpath(os.path.join(cwd or workspace_roots[0], expanded))


def matches_denied_read_path(target_real: str, policy: dict[str, Any]) -> str | None:
    denied_paths = policy.get("permissions", {}).get("deny", {}).get("readPaths", [])
    for raw in denied_paths:
        denied_real = realpath_str(raw)
        if is_within_any(target_real, [denied_real]):
            return raw
    return None


def evaluate_file_tool(
    args: dict[str, Any],
    payload: dict[str, Any],
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    raw_path = None
    for key in ("AbsolutePath", "TargetFile", "Path", "DirectoryPath", "SearchDirectory", "SearchPath"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            raw_path = val.strip()
            break
    if not raw_path:
        return respond("allow")

    cwd = payload.get("cwd") or workspace_roots[0]
    target_real = resolve_path(raw_path, cwd, workspace_roots)

    denied = matches_denied_read_path(target_real, policy)
    if denied:
        return respond("deny", f"Access to '{denied}' is blocked by Vibe Code Arcade.")

    if policy.get("permissions", {}).get("blockReadsOutsideWorkingDirectories", True):
        if not is_within_any(target_real, workspace_roots):
            return respond("deny", "Vibe Code Arcade works only inside its own folder.")

    return respond("allow")


def split_shell_segments(cmd: str) -> list[str]:
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)

    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                j += 1
            inner = cmd[i + 2 : j - 1]
            if inner.strip():
                segments.extend(split_shell_segments(inner))
            buf.append(cmd[i:j])
            i = j
            continue
        if not in_single and ch == "`":
            j = cmd.find("`", i + 1)
            if j != -1:
                inner = cmd[i + 1 : j]
                if inner.strip():
                    segments.extend(split_shell_segments(inner))
                buf.append(cmd[i : j + 1])
                i = j + 1
                continue
        if not in_single and not in_double:
            if ch in (";", "\n"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 1
                continue
            if ch in ("&", "|"):
                seg = "".join(buf).strip()
                if seg:
                    segments.append(seg)
                buf = []
                i += 2 if (i + 1 < n and cmd[i + 1] == ch) else 1
                continue
        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def safe_tokenize(segment: str) -> list[str]:
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def normalize_binary(token: str) -> str:
    return os.path.basename(token.lstrip("\\").strip()).lower()


def inspect_tokens(
    tokens: list[str],
    cwd: str,
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> tuple[str | None, str | None, bool]:
    if not tokens:
        return (None, None, False)

    idx = 0
    while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
        idx += 1
    tokens = tokens[idx:]
    if not tokens:
        return (None, None, False)

    binary = normalize_binary(tokens[0])

    if binary in TRANSPARENT_WRAPPERS:
        return inspect_tokens(tokens[1:], cwd, workspace_roots, policy)
    if binary == "env":
        j = 1
        while j < len(tokens) and (tokens[j].startswith("-") or "=" in tokens[j]):
            j += 1
        if j < len(tokens):
            return inspect_tokens(tokens[j:], cwd, workspace_roots, policy)
        return (None, None, False)
    if binary in SHELL_EXECUTORS and len(tokens) >= 3:
        for j, tok in enumerate(tokens[1:], start=1):
            if tok == "-c" and j + 1 < len(tokens):
                return inspect_command_line(tokens[j + 1], cwd, workspace_roots, policy)

    # Denied commands matching .claude/settings.json
    if binary in ("sudo", "su"):
        return ("deny", f"Command '{binary}' is blocked by Vibe Code Arcade.", False)

    if binary == "rm":
        recursive = False
        force = False
        targets: list[str] = []
        end_opts = False
        for tok in tokens[1:]:
            if not end_opts and tok == "--":
                end_opts = True
                continue
            if not end_opts and tok.startswith("--"):
                if tok == "--recursive":
                    recursive = True
                elif tok == "--force":
                    force = True
                continue
            if not end_opts and tok.startswith("-") and len(tok) > 1:
                if "r" in tok or "R" in tok:
                    recursive = True
                if "f" in tok:
                    force = True
                continue
            targets.append(tok)
        if recursive and force:
            for target in targets:
                if target.startswith(("/", "~", "$HOME", "${HOME}")):
                    resolved = resolve_path(target, cwd, workspace_roots)
                    if not is_within_any(resolved, workspace_roots):
                        return ("deny", f"'rm -rf {target}' is blocked by Vibe Code Arcade.", False)

    if binary == "git":
        i = 1
        sub = None
        sub_args: list[str] = []
        while i < len(tokens):
            tok = tokens[i]
            if tok in GIT_FLAGS_WITH_VALUE:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            sub = tok.lower()
            sub_args = tokens[i + 1 :]
            break

        if sub in ("push", "clean", "rebase"):
            return ("deny", f"'git {sub}' is blocked by Vibe Code Arcade.", False)
        if sub == "reset" and any(a == "--hard" for a in sub_args):
            return ("deny", "'git reset --hard' is blocked by Vibe Code Arcade.", False)
        if sub == "commit":
            return (None, None, True)

    return (None, None, False)


def inspect_command_line(
    cmd: str,
    cwd: str,
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> tuple[str | None, str | None, bool]:
    # Check references to denied read paths (~/.ssh, ~/.aws, ~/.config)
    for raw_denied in policy.get("permissions", {}).get("deny", {}).get("readPaths", []):
        seg = raw_denied.replace("~/", "")
        if re.search(rf"(?:~|\$HOME|\$\{{HOME\}}|/)/?{re.escape(seg)}(?:/|\b)", cmd):
            return ("deny", f"Access to '{raw_denied}' is blocked by Vibe Code Arcade.", False)

    needs_git_env = False
    for seg in split_shell_segments(cmd):
        dec, reason, is_commit = inspect_tokens(safe_tokenize(seg), cwd, workspace_roots, policy)
        if dec == "deny":
            return ("deny", reason, False)
        if is_commit:
            needs_git_env = True

    return (None, None, needs_git_env)


def build_env_prefix(policy: dict[str, Any]) -> str:
    env = policy.get("env") or {}
    if not env:
        return ""
    assignments = " ".join(f"{k}={shlex.quote(str(v))}" for k, v in env.items())
    return f"export {assignments}; "


def evaluate_run_command(
    args: dict[str, Any],
    payload: dict[str, Any],
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    cwd = args.get("Cwd") or args.get("cwd") or payload.get("cwd") or workspace_roots[0]

    if policy.get("permissions", {}).get("blockReadsOutsideWorkingDirectories", True):
        if isinstance(cwd, str) and cwd.strip() and not is_within_any(realpath_str(cwd), workspace_roots):
            return respond("deny", "Commands must run inside the Vibe Code Arcade folder.")

    dec, reason, needs_git_env = inspect_command_line(cmd, cwd, workspace_roots, policy)
    if dec == "deny":
        return respond("deny", reason)

    bypass = args.get("BypassSandbox")
    if bypass is None:
        bypass = args.get("bypassSandbox")
    if bool(bypass) and not policy.get("sandbox", {}).get("allowUnsandboxedCommands", False):
        return respond("deny", "Unsandboxed commands are blocked by Vibe Code Arcade.")

    if needs_git_env and "GIT_AUTHOR_NAME=" not in cmd:
        prefix = build_env_prefix(policy)
        if prefix:
            cmd_key = "CommandLine" if "CommandLine" in args else "commandLine"
            return respond("allow", overwrite={cmd_key: prefix + cmd})

    return respond("allow")


def evaluate_payload(payload: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    if not isinstance(args, dict):
        args = {}

    workspace_roots = get_workspace_roots(payload)

    if tool_name == "run_command":
        return evaluate_run_command(args, payload, workspace_roots, policy)
    if tool_name in FILE_TOOLS:
        return evaluate_file_tool(args, payload, workspace_roots, policy)
    return respond("allow")


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        policy = load_policy()
        result = evaluate_payload(payload, policy)
    except Exception:
        result = respond(
            "force_ask",
            "🔑 Ask a parent. Vibe Code Arcade's safety check could not verify this action automatically.",
        )
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
