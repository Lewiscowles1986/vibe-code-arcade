# Adding Support for Other AI Tools & Models

Vibe Code Arcade keeps its shared rules in [`AGENTS.md`](../AGENTS.md) and its canonical guardrail policy in [`.agents/policy.json`](../.agents/policy.json). When expanding the toolkit to a new AI coding app or model runtime, map each of the five guardrail pillars below to that tool's native workspace mechanisms.

## Guardrail parity matrix

| Guardrail pillar | Claude Code (`.claude/settings.json`) | Codex (`.codex/config.toml`) | Google Antigravity (`.agents/hooks.json` + App/CLI settings) |
| --- | --- | --- | --- |
| **Shared rules** | `CLAUDE.md` (`@AGENTS.md`) | `AGENTS.md` (native) | `AGENTS.md` (native) |
| **Banned commands** | `permissions.deny` (`Bash(...)`) | Sandbox + `approval_policy = "on-request"` | `.agents/hooks.json` (`PreToolUse` hard `deny`) + optional `/permissions` deny list |
| **Filesystem permissions** | `blockReadsOutsideWorkingDirectories: true` + `Read(...)` deny list | `sandbox_mode = "workspace-write"` | `.agents/hooks.json` (workspace-only + sensitive path deny + toolkit write protection) + native workspace isolation |
| **Terminal sandboxing** | `sandbox.enabled: true`, `allowUnsandboxedCommands: false` | `sandbox_mode = "workspace-write"` | Native OS sandbox (`Default` preset / `--sandbox`) + hook blocks `BypassSandbox: true` |
| **Network restriction** | `sandbox.network.allowedDomains: []` | `network_access = false`, `web_search = "live"` | Sandbox offline by default + hook gates `curl`/`wget`/installers/`read_url`/browser via `.agents/policy.json` |
| **Anonymous save points** | `env.GIT_AUTHOR_*` / `GIT_COMMITTER_*` | `[shell_environment_policy.set]` | Hook `PreToolUse` `overwrite` exports `GIT_AUTHOR_*` / `GIT_COMMITTER_*` on `git commit` |

## Checklist for adding a new AI tool

When adding another AI tool (for example, Gemini CLI, Cursor, Windsurf, GitHub Copilot, or OpenCode):

1. **Rule discovery**: Check whether the tool reads `AGENTS.md` natively. Only add a tool-specific pointer file (such as `GEMINI.md` or `.cursor/rules/`) if the tool ignores `AGENTS.md` — and point it back to `AGENTS.md` instead of duplicating the rules.
2. **Only restrict, never loosen**: Tool settings checked into this repo should narrow permissions, never auto-approve edits, shell commands, or web fetches that the app would otherwise ask a parent about.
3. **Map `.agents/policy.json` to native enforcement**:
   - **OS sandbox**: Enable workspace-write sandboxing and disable unsandboxed escape hatches where the tool supports it.
   - **Network isolation**: Keep shell commands offline (`allowedDomains: []`) while allowing web search if the tool separates search from command networking.
   - **Banned commands & sensitive paths**: Mirror `commands.deniedBinaries`, `commands.deniedGitSubcommands`, and `filesystem.deniedPathSegments` in the tool's native deny list and/or pre-tool hook.
   - **Anonymous git commits**: Configure `GIT_AUTHOR_NAME="Vibe Code Arcade"`, `GIT_AUTHOR_EMAIL="arcade@localhost"`, `GIT_COMMITTER_NAME="Vibe Code Arcade"`, and `GIT_COMMITTER_EMAIL="arcade@localhost"` via environment config or hook rewrite.
4. **Keep `.gitignore` intact**: Because `.gitignore` ignores everything at the repo root except `games/` and `arcade/` (so family save points only commit their games), use `git add -f` when adding new toolkit config folders to this repository.
5. **Document parent steps**: Add a short tool guide in `docs/` and update [`START_HERE.md`](../START_HERE.md) with the recommended fast model and safety preset in plain English.
