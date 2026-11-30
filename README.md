# Vibe Code Arcade: a toolkit for learning AI with your kids.

[![The Vibe Code Arcade homepage: a family on the sofa, seen from behind, cheering at a dragon football game they made on the big TV](.github/homepage.jpg)](https://vibecodearcade.org)

[Vibe Code Arcade](https://vibecodearcade.org) is a set of rules that allow non-technical parents to learn AI with their kids. If you've arrived to this version on github, that's probably not you! You're still welcome to have a poke around and learn more about the toolkit.

If you'd like to see the rules this repo contains in plain English, you can find them here: [vibecodearcade.org/rulebook](https://vibecodearcade.org/rulebook). Failing that, I suggest pointing your favourite AI at this URL and asking it to visualise how the process works.

## Supported AI apps

This folder includes shared rules (`AGENTS.md`) plus tool-specific safety guardrails (banned commands, workspace-only permissions, terminal sandboxing, network restrictions, and anonymous save points):

- **Claude Code** — `CLAUDE.md` and `.claude/settings.json`
- **Codex** — `AGENTS.md` and `.codex/config.toml`
- **Google Antigravity** (App, CLI, IDE, and extensions) — `AGENTS.md`, `.agents/hooks.json`, and `.agents/policy.json` (see [docs/antigravity.md](docs/antigravity.md))

For expanding the toolkit to additional AI tools and models using the shared policy, see [docs/adding-ai-tools.md](docs/adding-ai-tools.md).

## Licence

By Pete Curran. Shared under
[Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/)
(CC BY 4.0): the toolkit can be copied, modified and shared as long as you credit Vibe Code Arcade and Pete Curran and link to vibecodearcade.org. See
`LICENSE`.
