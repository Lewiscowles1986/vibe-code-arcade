#!/usr/bin/env python3
"""Vibe Code Arcade PreToolUse guardrail hook for Google Antigravity.

Enforces folder-level safety rules from .agents/policy.json:
  - Hard-denies banned commands (sudo, su, destructive rm, git push/reset --hard/clean/rebase/config, etc.)
  - Blocks or gates sandbox bypass (BypassSandbox=true)
  - Restricts filesystem access to the arcade workspace and blocks sensitive paths (~/.ssh, ~/.aws, ~/.config, etc.)
  - Protects toolkit rule/config files from in-session tampering
  - Restricts network access (shell downloads/installers, URL reads, external browser URLs)
  - Injects anonymous Vibe Code Arcade git identity on git commit without using git config or git -c

This hook ONLY restricts: passing checks always return {"decision": "allow"}
(never "auto_approve") so Antigravity's own sandbox and permission presets stay in full effect.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


SCRIPT_DIR = Path(__file__).resolve().parent
AGENTS_DIR = SCRIPT_DIR.parent
ARCADE_ROOT = AGENTS_DIR.parent
POLICY_PATH = AGENTS_DIR / "policy.json"

FILE_READ_TOOLS = {
    "view_file",
    "read_file",
    "list_dir",
    "find_by_name",
    "grep_search",
}

FILE_WRITE_TOOLS = {
    "write_to_file",
    "write_file",
    "replace_file_content",
    "multi_replace_file_content",
    "edit_file",
}

URL_READ_TOOLS = {"read_url_content", "read_url"}

LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

TRANSPARENT_WRAPPERS = {"command", "builtin", "nohup", "nice", "time", "exec"}

SHELL_EXECUTORS = {"sh", "bash", "zsh", "dash", "ksh"}

SENSITIVE_CMD_PATTERNS = [
    re.compile(r"(?:^|[\s'\"=:/])(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|aws|config|gnupg|kube|docker|gemini|claude|codex|netrc|npmrc|pypirc|git-credentials)\b", re.IGNORECASE),
    re.compile(r"/\.(?:ssh|aws|config|gnupg|kube|docker|gemini|claude|codex)(?:/|\b)", re.IGNORECASE),
    re.compile(r"/etc/(?:shadow|sudoers)\b", re.IGNORECASE),
    re.compile(r"Library/Keychains\b", re.IGNORECASE),
    re.compile(r"Library/Application Support/(?:Google/Chrome|Firefox|Safari)\b", re.IGNORECASE),
]

INTERPRETER_NETWORK_RE = re.compile(
    r"\b(?:urllib|http\.client|requests|httpx|aiohttp|socket\.create_connection|fetch\s*\(|https?\.get|https?\.request)\b",
    re.IGNORECASE,
)

URL_EXTRACT_RE = re.compile(r"https?://[^\s'\"<>()]+|file://[^\s'\"<>()]+", re.IGNORECASE)

GIT_FLAGS_WITH_VALUE = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
}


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
    expanded = os.path.expanduser(str(path))
    return os.path.realpath(expanded)


def get_workspace_roots(payload: dict[str, Any]) -> list[str]:
    roots: list[str] = []
    for raw in payload.get("workspacePaths") or []:
        if isinstance(raw, str) and raw.strip():
            roots.append(realpath_str(raw))
    if not roots:
        roots.append(realpath_str(ARCADE_ROOT))
    return roots


def is_within_any(target: str, roots: list[str]) -> bool:
    for root in roots:
        try:
            if os.path.commonpath([target, root]) == root:
                return True
        except ValueError:
            continue
    return False


def matches_denied_path(target_real: str, policy: dict[str, Any]) -> str | None:
    norm = target_real.replace("\\", "/")
    norm_lower = norm.lower()
    parts_lower = [p.lower() for p in Path(norm).parts]

    for seg in policy.get("filesystem", {}).get("deniedPathSegments", []):
        seg_norm = seg.replace("\\", "/").strip("/")
        seg_lower = seg_norm.lower()
        if seg.startswith("/"):
            if norm_lower == "/" + seg_lower or norm_lower.startswith("/" + seg_lower + "/"):
                return seg
        elif "/" in seg_norm:
            if "/" + seg_lower + "/" in norm_lower + "/" or norm_lower.endswith("/" + seg_lower):
                return seg
        else:
            if seg_lower in parts_lower:
                return seg
    return None


def is_protected_toolkit_path(target_real: str, workspace_roots: list[str], policy: dict[str, Any]) -> bool:
    fs_policy = policy.get("filesystem", {})
    if not fs_policy.get("protectToolkitFiles", True):
        return False
    protected_rel = fs_policy.get("protectedToolkitPaths", [])
    for root in workspace_roots:
        for rel in protected_rel:
            candidate = realpath_str(Path(root) / rel)
            if is_within_any(target_real, [candidate]):
                return True
    return False


def resolve_tool_path(raw_path: str, cwd: str, workspace_roots: list[str]) -> str:
    expanded = os.path.expanduser(raw_path)
    if os.path.isabs(expanded):
        return os.path.realpath(expanded)
    base = cwd if cwd else workspace_roots[0]
    return os.path.realpath(os.path.join(base, expanded))


def host_matches_allowlist(host: str, allowed_domains: list[str]) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return False
    for domain in allowed_domains:
        d = domain.strip().lower().lstrip(".").rstrip(".")
        if not d:
            continue
        if h == d or h.endswith("." + d):
            return True
    return False


def check_url(url: str, workspace_roots: list[str], policy: dict[str, Any]) -> dict[str, Any] | None:
    net = policy.get("network", {})
    url_policy = net.get("urlPolicy", "force_ask")
    allowed_domains = net.get("allowedDomains", [])
    allow_localhost = bool(net.get("allowLocalhostBrowser", True))

    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme == "file":
        file_real = realpath_str(parsed.path)
        if not is_within_any(file_real, workspace_roots):
            return respond("deny", "Vibe Code Arcade cannot open local files outside this arcade folder.")
        return None

    host = (parsed.hostname or "").lower()
    if allow_localhost and host in LOCALHOST_HOSTS:
        return None
    if host_matches_allowlist(host, allowed_domains):
        return None

    if url_policy == "deny":
        return respond(
            "deny",
            f"Network access to '{host or url}' is blocked by Vibe Code Arcade (.agents/policy.json).",
        )
    return respond(
        "force_ask",
        f"🔑 Ask a parent. Opening or reading '{host or url}' needs a parent's OK.",
    )


def evaluate_file_tool(
    tool_name: str,
    args: dict[str, Any],
    payload: dict[str, Any],
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    path_keys = ("AbsolutePath", "TargetFile", "Path", "DirectoryPath", "SearchDirectory", "SearchPath")
    raw_path = None
    for key in path_keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            raw_path = val.strip()
            break

    if not raw_path:
        return respond("allow")

    cwd = payload.get("cwd") or workspace_roots[0]
    target_real = resolve_tool_path(raw_path, cwd, workspace_roots)

    denied_seg = matches_denied_path(target_real, policy)
    if denied_seg:
        return respond(
            "deny",
            f"Vibe Code Arcade is not allowed to access sensitive path '{denied_seg}'.",
        )

    is_write = tool_name in FILE_WRITE_TOOLS
    if is_write and is_protected_toolkit_path(target_real, workspace_roots, policy):
        return respond(
            "deny",
            "Vibe Code Arcade's safety rules and settings cannot be edited during play.",
        )

    fs_policy = policy.get("filesystem", {})
    if fs_policy.get("blockOutsideWorkspace", True):
        allowed_roots = list(workspace_roots)
        art_dir = payload.get("artifactDirectoryPath")
        if fs_policy.get("allowArtifactDirectory", True) and isinstance(art_dir, str) and art_dir.strip():
            allowed_roots.append(realpath_str(art_dir))
        if not is_within_any(target_real, allowed_roots):
            return respond(
                "deny",
                "Vibe Code Arcade works only inside its own folder. Files outside this folder are off limits.",
            )

    return respond("allow")


def split_shell_segments(cmd: str) -> list[str]:
    """Split a shell command on top-level control operators and extract subshell bodies."""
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

        # Extract $(...) subshells even inside double quotes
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

        # Extract backtick subshells outside single quotes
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
                if i + 1 < n and cmd[i + 1] == ch:
                    i += 2
                else:
                    i += 1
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
    cleaned = token.lstrip("\\").strip()
    return os.path.basename(cleaned).lower()


def extract_redirection_targets(segment: str, tokens: list[str]) -> list[str]:
    targets: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in (">", ">>", "1>", "1>>", "2>", "2>>", "&>", "&>>"):
            if i + 1 < len(tokens):
                targets.append(tokens[i + 1])
            i += 2
            continue
        m = re.match(r"^(?:[0-9&]*)>>?(.+)$", tok)
        if m:
            targets.append(m.group(1))
        i += 1
    # Also catch unspaced redirections like `echo x>AGENTS.md` outside quotes
    for m in re.finditer(r"(?:^|[^'\"])>>?\s*([^\s'\"|&;]+)", segment):
        cand = m.group(1)
        if cand and cand not in targets:
            targets.append(cand)
    return targets


def check_rm_command(
    tokens: list[str],
    cwd: str,
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> tuple[str | None, str | None]:
    recursive = False
    targets: list[str] = []
    end_of_opts = False

    for tok in tokens[1:]:
        if not end_of_opts and tok == "--":
            end_of_opts = True
            continue
        if not end_of_opts and tok.startswith("--"):
            if tok == "--recursive":
                recursive = True
            continue
        if not end_of_opts and tok.startswith("-") and len(tok) > 1:
            if "r" in tok or "R" in tok:
                recursive = True
            continue
        targets.append(tok)

    for target in targets:
        if target in ("/", "/*", "~", "~/", "$HOME", "${HOME}", "..", "../", "*"):
            return ("deny", f"Destructive delete target '{target}' is blocked by Vibe Code Arcade.")
        if target.startswith(("/", "~", "$HOME", "${HOME}", "..")):
            resolved = resolve_tool_path(target, cwd, workspace_roots)
            if not is_within_any(resolved, workspace_roots):
                return ("deny", f"Deleting '{target}' outside the arcade folder is blocked.")
        resolved = resolve_tool_path(target, cwd, workspace_roots)
        if not is_within_any(resolved, workspace_roots):
            return ("deny", f"Deleting '{target}' outside the arcade folder is blocked.")
        if is_protected_toolkit_path(resolved, workspace_roots, policy):
            return ("deny", "Vibe Code Arcade's safety rules and settings cannot be deleted.")

    if recursive:
        return (
            "force_ask",
            "🔑 Ask a parent. Deleting a whole folder or game inside the arcade needs a parent's OK.",
        )
    return (None, None)


def check_git_command(
    tokens: list[str],
    cwd: str,
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> tuple[str | None, str | None, bool]:
    """Return (decision, reason, is_commit_op)."""
    denied_subs = set(policy.get("commands", {}).get("deniedGitSubcommands", []))
    i = 1
    subcommand = None
    sub_args: list[str] = []

    while i < len(tokens):
        tok = tokens[i]
        if tok == "-c" or tok.startswith("-c=") or tok == "--config-env" or tok.startswith("--config-env="):
            return ("deny", "Save points must not use 'git -c' or modify git configuration.", False)
        if tok in ("-C", "--git-dir", "--work-tree"):
            if i + 1 < len(tokens):
                dir_real = resolve_tool_path(tokens[i + 1], cwd, workspace_roots)
                if not is_within_any(dir_real, workspace_roots):
                    return ("deny", "Git commands must stay inside the Vibe Code Arcade folder.", False)
            i += 2
            continue
        if tok.startswith(("--git-dir=", "--work-tree=")):
            val = tok.split("=", 1)[1]
            dir_real = resolve_tool_path(val, cwd, workspace_roots)
            if not is_within_any(dir_real, workspace_roots):
                return ("deny", "Git commands must stay inside the Vibe Code Arcade folder.", False)
            i += 1
            continue
        if tok in GIT_FLAGS_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcommand = tok.lower()
        sub_args = tokens[i + 1 :]
        break

    if not subcommand:
        return (None, None, False)

    if subcommand in denied_subs:
        return ("deny", f"'git {subcommand}' is blocked to protect save points and keep games local.", False)
    if subcommand == "reset" and any(a == "--hard" for a in sub_args):
        return ("deny", "'git reset --hard' is blocked to protect save points.", False)
    if subcommand == "remote" and any(a in ("add", "set-url", "set-push-url", "rename") for a in sub_args):
        return ("deny", "Changing git remotes is blocked to keep games local.", False)
    if subcommand == "reflog" and any(a in ("expire", "delete") for a in sub_args):
        return ("deny", "Deleting git save-point history is blocked.", False)
    if subcommand == "gc" and any(a.startswith("--prune") for a in sub_args):
        return ("deny", "Pruning git save-point history is blocked.", False)

    is_commit_op = subcommand in {"commit", "merge", "revert", "cherry-pick"}
    return (None, None, is_commit_op)


def inspect_command_tokens(
    segment: str,
    tokens: list[str],
    cwd: str,
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> tuple[str | None, str | None, bool]:
    """Inspect one tokenized command segment. Returns (decision, reason, needs_git_identity)."""
    if not tokens:
        return (None, None, False)

    # Check shell redirections targeting protected or outside-workspace files
    for redir_target in extract_redirection_targets(segment, tokens):
        if redir_target == "/dev/null":
            continue
        resolved = resolve_tool_path(redir_target, cwd, workspace_roots)
        if matches_denied_path(resolved, policy):
            return ("deny", f"Writing to sensitive path '{redir_target}' is blocked.", False)
        if is_protected_toolkit_path(resolved, workspace_roots, policy):
            return ("deny", "Vibe Code Arcade's safety rules and settings cannot be modified.", False)
        if policy.get("filesystem", {}).get("blockOutsideWorkspace", True) and not is_within_any(resolved, workspace_roots):
            return ("deny", f"Writing to '{redir_target}' outside the arcade folder is blocked.", False)

    # Strip leading env variable assignments (FOO=bar cmd ...)
    idx = 0
    while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
        idx += 1
    tokens = tokens[idx:]
    if not tokens:
        return (None, None, False)

    binary = normalize_binary(tokens[0])

    # Unwrap transparent wrappers
    if binary in TRANSPARENT_WRAPPERS:
        return inspect_command_tokens(segment, tokens[1:], cwd, workspace_roots, policy)
    if binary == "timeout" and len(tokens) > 2:
        # timeout [flags] DURATION COMMAND ...
        j = 1
        while j < len(tokens) and tokens[j].startswith("-"):
            j += 1
        return inspect_command_tokens(segment, tokens[j + 1 :], cwd, workspace_roots, policy)
    if binary == "xargs" and len(tokens) > 1:
        j = 1
        while j < len(tokens) and tokens[j].startswith("-"):
            j += 1
        if j < len(tokens):
            return inspect_command_tokens(segment, tokens[j:], cwd, workspace_roots, policy)
    if binary == "env":
        # Bare `env` dumps host secrets; `env VAR=val cmd` unwraps to `cmd`
        j = 1
        while j < len(tokens) and (tokens[j].startswith("-") or "=" in tokens[j]):
            j += 1
        if j < len(tokens):
            return inspect_command_tokens(segment, tokens[j:], cwd, workspace_roots, policy)
        return ("deny", "Inspecting host environment variables is blocked by Vibe Code Arcade.", False)
    if binary in SHELL_EXECUTORS and len(tokens) >= 3:
        # Inspect inner command passed to `sh -c "..."`
        for j, tok in enumerate(tokens[1:], start=1):
            if tok == "-c" and j + 1 < len(tokens):
                return evaluate_command_line_segments(tokens[j + 1], cwd, workspace_roots, policy)

    cmds_policy = policy.get("commands", {})
    denied_bins = {b.lower() for b in cmds_policy.get("deniedBinaries", [])}
    ask_bins = {b.lower() for b in cmds_policy.get("askParentBinaries", [])}
    pkg_mgrs = cmds_policy.get("askParentPackageManagers", {})

    if binary in denied_bins:
        return ("deny", f"Command '{binary}' is blocked by Vibe Code Arcade.", False)

    if binary == "rm":
        dec, reason = check_rm_command(tokens, cwd, workspace_roots, policy)
        return (dec, reason, False)

    if binary == "rmdir":
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            resolved = resolve_tool_path(tok, cwd, workspace_roots)
            if not is_within_any(resolved, workspace_roots):
                return ("deny", f"Removing '{tok}' outside the arcade folder is blocked.", False)
            if is_protected_toolkit_path(resolved, workspace_roots, policy):
                return ("deny", "Vibe Code Arcade's safety rules and settings cannot be deleted.", False)
        return ("force_ask", "🔑 Ask a parent. Deleting a folder inside the arcade needs a parent's OK.", False)

    if binary in ("mv", "cp", "ln", "touch", "tee"):
        path_args = [t for t in tokens[1:] if not t.startswith("-")]
        for raw in path_args:
            resolved = resolve_tool_path(raw, cwd, workspace_roots)
            if matches_denied_path(resolved, policy):
                return ("deny", f"Accessing sensitive path '{raw}' is blocked.", False)
            if is_protected_toolkit_path(resolved, workspace_roots, policy):
                return ("deny", "Vibe Code Arcade's safety rules and settings cannot be changed.", False)
            if policy.get("filesystem", {}).get("blockOutsideWorkspace", True) and not is_within_any(resolved, workspace_roots):
                return ("deny", f"Accessing '{raw}' outside the arcade folder is blocked.", False)

    if binary in ("cat", "head", "tail", "less", "more", "ls", "find", "base64", "xxd", "strings", "open"):
        for raw in tokens[1:]:
            if raw.startswith("-"):
                continue
            if raw.startswith(("/", "~", "..", "$HOME", "${HOME}")):
                resolved = resolve_tool_path(raw, cwd, workspace_roots)
                if matches_denied_path(resolved, policy):
                    return ("deny", f"Reading sensitive path '{raw}' is blocked.", False)
                if policy.get("filesystem", {}).get("blockOutsideWorkspace", True) and not is_within_any(resolved, workspace_roots):
                    if not resolved.startswith(("/dev/", "/tmp/", "/private/tmp/")):
                        return ("deny", f"Accessing '{raw}' outside the arcade folder is blocked.", False)

    if binary == "git":
        return check_git_command(tokens, cwd, workspace_roots, policy)

    if binary in ask_bins:
        return (
            "force_ask",
            f"🔑 Ask a parent. Running '{binary}' to download or install software needs a parent's OK.",
            False,
        )

    if binary in pkg_mgrs:
        ask_subs = {s.lower() for s in pkg_mgrs[binary]}
        for tok in tokens[1:]:
            if tok.startswith("-"):
                continue
            if tok.lower() in ask_subs:
                return (
                    "force_ask",
                    f"🔑 Ask a parent. Running '{binary} {tok}' to install or download packages needs a parent's OK.",
                    False,
                )
            break

    if binary in ("python", "python3", "node", "ruby", "perl"):
        joined = " ".join(tokens[1:])
        if INTERPRETER_NETWORK_RE.search(joined):
            return (
                "force_ask",
                "🔑 Ask a parent. Making network requests from a command needs a parent's OK.",
                False,
            )

    return (None, None, False)


def evaluate_command_line_segments(
    cmd: str,
    cwd: str,
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> tuple[str | None, str | None, bool]:
    # Check raw command for sensitive paths
    for pat in SENSITIVE_CMD_PATTERNS:
        if pat.search(cmd):
            return ("deny", "Accessing sensitive user or system paths is blocked by Vibe Code Arcade.", False)

    ask_reason: str | None = None
    needs_git_identity = False

    for seg in split_shell_segments(cmd):
        tokens = safe_tokenize(seg)
        dec, reason, is_commit = inspect_command_tokens(seg, tokens, cwd, workspace_roots, policy)
        if dec == "deny":
            return ("deny", reason, False)
        if dec == "force_ask" and not ask_reason:
            ask_reason = reason
        if is_commit:
            needs_git_identity = True

    if ask_reason:
        return ("force_ask", ask_reason, False)
    return (None, None, needs_git_identity)


def build_git_identity_prefix(policy: dict[str, Any]) -> str:
    ident = policy.get("gitIdentity", {})
    author_name = shlex.quote(ident.get("authorName", "Vibe Code Arcade"))
    author_email = shlex.quote(ident.get("authorEmail", "arcade@localhost"))
    committer_name = shlex.quote(ident.get("committerName", "Vibe Code Arcade"))
    committer_email = shlex.quote(ident.get("committerEmail", "arcade@localhost"))
    return (
        f"export GIT_AUTHOR_NAME={author_name} "
        f"GIT_AUTHOR_EMAIL={author_email} "
        f"GIT_COMMITTER_NAME={committer_name} "
        f"GIT_COMMITTER_EMAIL={committer_email}; "
    )


def evaluate_run_command(
    args: dict[str, Any],
    payload: dict[str, Any],
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    cwd = args.get("Cwd") or args.get("cwd") or payload.get("cwd") or workspace_roots[0]

    # Enforce Cwd inside workspace
    if isinstance(cwd, str) and cwd.strip():
        cwd_real = realpath_str(cwd)
        if policy.get("filesystem", {}).get("blockOutsideWorkspace", True) and not is_within_any(cwd_real, workspace_roots):
            return respond("deny", "Commands must run inside the Vibe Code Arcade folder.")

    # Inspect command contents first so banned commands are always hard-denied
    # even if BypassSandbox is also set.
    dec, reason, needs_git_identity = evaluate_command_line_segments(cmd, cwd, workspace_roots, policy)
    if dec == "deny":
        return respond("deny", reason)

    # Enforce terminal sandbox boundary
    bypass = args.get("BypassSandbox")
    if bypass is None:
        bypass = args.get("bypassSandbox")
    if bool(bypass):
        bypass_policy = policy.get("sandbox", {}).get("bypassPolicy", "deny")
        if bypass_policy == "deny":
            return respond(
                "deny",
                "Running commands outside the terminal sandbox is blocked by Vibe Code Arcade (.agents/policy.json).",
            )
        return respond(
            "force_ask",
            "🔑 Ask a parent. This command wants to run outside the terminal sandbox with host or network access.",
        )

    if dec == "force_ask":
        return respond("force_ask", reason)

    # Inject anonymous Vibe Code Arcade git identity on commits
    if needs_git_identity and "GIT_AUTHOR_NAME=" not in cmd:
        prefix = build_git_identity_prefix(policy)
        cmd_key = "CommandLine" if "CommandLine" in args else "commandLine"
        return respond("allow", overwrite={cmd_key: prefix + cmd})

    return respond("allow")


def evaluate_network_or_subagent_tool(
    tool_name: str,
    args: dict[str, Any],
    workspace_roots: list[str],
    policy: dict[str, Any],
) -> dict[str, Any]:
    if tool_name == "search_web":
        if policy.get("network", {}).get("allowWebSearch", True):
            return respond("allow")
        return respond("deny", "Web search is disabled in .agents/policy.json.")

    if tool_name in URL_READ_TOOLS:
        url = args.get("Url") or args.get("url") or ""
        if isinstance(url, str) and url.strip():
            verdict = check_url(url.strip(), workspace_roots, policy)
            if verdict:
                return verdict
        return respond("allow")

    if tool_name.startswith("browser_"):
        for val in args.values():
            if isinstance(val, str):
                for url in URL_EXTRACT_RE.findall(val):
                    verdict = check_url(url, workspace_roots, policy)
                    if verdict:
                        return verdict
        return respond("allow")

    if tool_name == "invoke_subagent":
        specs: list[dict[str, Any]] = []
        if isinstance(args.get("Subagents"), list):
            specs = [s for s in args["Subagents"] if isinstance(s, dict)]
        else:
            specs = [args]
        for spec in specs:
            tname = str(spec.get("TypeName") or spec.get("type_name") or "").lower()
            prompt = str(spec.get("Prompt") or spec.get("prompt") or "")
            if tname == "browser":
                for url in URL_EXTRACT_RE.findall(prompt):
                    verdict = check_url(url, workspace_roots, policy)
                    if verdict:
                        return verdict
        return respond("allow")

    if tool_name == "run_workflow":
        return respond(
            "force_ask",
            "🔑 Ask a parent. Running an automated multi-agent workflow needs a parent's OK.",
        )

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

    if tool_name in FILE_READ_TOOLS or tool_name in FILE_WRITE_TOOLS:
        return evaluate_file_tool(tool_name, args, payload, workspace_roots, policy)

    return evaluate_network_or_subagent_tool(tool_name, args, workspace_roots, policy)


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
