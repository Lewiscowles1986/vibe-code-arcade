# Using Vibe Code Arcade with Google Antigravity

Google Antigravity (App, CLI, IDE, and IDE extensions) works with this folder out of the box.

## What switches on automatically

When you open this folder in Antigravity, two workspace-level features load automatically without extra setup:

1. **The rulebook (`AGENTS.md`)** — Antigravity reads `AGENTS.md` natively at the workspace root on every turn.
2. **Deterministic safety hooks (`.agents/hooks.json` + `.agents/policy.json`)** — Before running commands, reading or editing files, fetching URLs, or delegating to the browser subagent, `.agents/hooks/guardrail.sh` enforces the folder's hard lines across every Antigravity surface and permission preset:
   - **Banned commands (hard deny)**: blocks `sudo`, `su`, `doas`, `chmod`/`chown`, `mkfs`/`dd`/`diskutil`, `ssh`/`scp`/`nc`, `env`/`printenv`, destructive `rm` outside the folder, and history-rewriting or publishing git commands (`git push`, `git reset --hard`, `git clean`, `git rebase`, `git config`, `git -c`).
   - **Sandbox enforcement (hard deny by default)**: blocks `run_command` requests that try to bypass the terminal sandbox (`BypassSandbox: true`).
   - **Workspace-only filesystem (hard deny)**: blocks reading, searching, or writing files outside the arcade folder, blocks sensitive paths (`.ssh`, `.aws`, `.config`, `.gnupg`, `.kube`, `.env`, Keychains, browser profiles), and prevents the AI from editing toolkit rule/config files (`AGENTS.md`, `.agents/`, `.claude/`, `.codex/`).
   - **Network restrictions**: keeps sandboxed commands offline, requires explicit parent confirmation (`force_ask`, never cached) for shell downloads/installers (`curl`, `wget`, `npm install`, `pip install`, `brew`, etc.) and any external URL not in `network.allowedDomains` (empty by default). Local browser testing (`localhost` / `127.0.0.1` / `file://` inside this folder) and web search stay allowed by default.
   - **Anonymous save points**: automatically injects `GIT_AUTHOR_NAME="Vibe Code Arcade"` and `arcade@localhost` on `git commit` so commits never expose a parent's real name or email and never require `git config` or `git -c`.

> **Fail-closed safety:** The hook requires Python 3 (checked without triggering macOS's Xcode Command Line Tools popup). If Python 3 is not installed on the machine, the hook falls back to `force_ask` so every guarded action pauses for a parent.

## Recommended Antigravity settings

Antigravity stores permission presets and OS-level terminal sandbox toggles in app/user settings rather than inside the project folder. Pair the workspace hooks above with these native Antigravity settings for full defense in depth.

### Antigravity App (recommended for families)

1. **Open this folder as a Project** (in **Local** mode, or use **Knowledge Work** layout under **Settings > General > Interface Layout** for a calmer, kid-friendly interface).
2. **Keep the Permission Preset on `Default`** (**Settings > Projects > Vibe Code Arcade**, or the permissions picker above the prompt box):
   - **Terminal sandbox is ON** (macOS Seatbelt `sandbox-exec`, Linux kernel namespaces, or Windows 11 24H2+ AppContainer).
   - Sandboxed commands have **no outbound network access** as long as you do not add domains to your `read_url` allowlist.
   - Any command needing host access, any non-workspace file access, and any `read_url` / `execute_url` / `download_url` request prompts for approval.
   - Avoid **Turbo** mode (turns off the sandbox) and avoid **Auto** mode if you want every host command to ask a parent.
3. **Choose a fast model**: **Gemini 4 Hydrogen** is fast and available on every Antigravity plan (including Free). **Gemini 4 Neon** or **Orchestrator** are good options on Google AI Pro/Ultra for more ambitious games.
4. *(Optional)* Add project-level **Deny** rules under **Settings > Projects > Vibe Code Arcade** mirroring `.agents/antigravity-cli-settings.example.json`.

### Antigravity CLI (`agy`)

1. Start `agy` inside this folder with the sandbox explicitly enabled:

   ```bash
   agy --sandbox --mode=""
   ```

   *(By default since CLI v1.5.7, `agy` starts in `auto` mode, which may approve safe host commands automatically. Passing `--mode=""` or setting `"agentMode": ""` in settings keeps it asking a parent.)*
2. Optionally copy or merge [`.agents/antigravity-cli-settings.example.json`](../.agents/antigravity-cli-settings.example.json) into `~/.gemini/antigravity-cli/settings.json` (or manage rules interactively with `/permissions`).
3. Verify the workspace hooks loaded by typing `/hooks` inside `agy`.

### Antigravity IDE / IDE Extensions

1. Open this folder as the workspace root.
2. In Antigravity settings, enable **Strict Mode** (turns on the terminal sandbox with network access denied and forces review on commands and browser actions), **or** enable **Enable Terminal Sandbox** and keep **Sandbox Allow Network** turned **OFF**.

## Customizing guardrails (`.agents/policy.json`)

Parents can tune workspace guardrails in one place — [`.agents/policy.json`](../.agents/policy.json) — without editing hook code:

| Setting | Default | What it controls |
| --- | --- | --- |
| `sandbox.bypassPolicy` | `"deny"` | Set to `"force_ask"` if you want Antigravity to prompt a parent instead of hard-blocking unsandboxed commands. |
| `network.urlPolicy` | `"force_ask"` | Set to `"deny"` for strict offline mode (blocks all `read_url` and external browser URLs outside `allowedDomains`). |
| `network.allowedDomains` | `[]` | Add domains (e.g. `["cdn.jsdelivr.net"]`) that do not require a parent prompt. |
| `network.allowWebSearch` | `true` | Set to `false` to block `search_web` completely. |
| `network.allowLocalhostBrowser` | `true` | Allows testing the family's own games on `localhost` / `127.0.0.1` in the built-in browser. |
| `filesystem.blockOutsideWorkspace` | `true` | Blocks file reads, writes, and searches outside the arcade folder. |
| `filesystem.protectToolkitFiles` | `true` | Prevents the AI from editing `AGENTS.md`, `.agents/`, `.claude/`, or `.codex/` during play. |
