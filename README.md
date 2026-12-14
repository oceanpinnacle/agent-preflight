# agent-preflight

> Pre-install safety checks for AI agent skills and GitHub repositories.

AI coding agents such as Claude Code and Codex can pull skills, plugins and
repositories straight from the internet and run them. `agent-preflight` sits in
front of that step: it intercepts the install, inspects the source and the
repository's reputation, and reports risk signals **before** anything lands on
your machine.

> **Status:** early development (MVP). Not ready for use.

## Planned MVP

1. **Install interception** — a Claude Code `PreToolUse` hook that catches
   `git clone`, `npx skills add`, `curl | sh` and similar commands, and blocks
   or asks for confirmation when risk is found.
2. **Reputation signals** — repository age, star velocity, author history,
   typosquatting against well-known skill names, and issues that mention
   malware.
3. **Static checks** — suspicious patterns in `SKILL.md` and bundled scripts
   (hidden instructions, invisible Unicode, exfiltration, obfuscation).
4. **Update pinning** — record a hash at install time and re-scan only the
   changed files when a skill is updated.

## Usage

```sh
agent-preflight scan path/to/skill          # human-readable report
agent-preflight scan --json path/to/skill   # machine-readable report
agent-preflight check owner/name            # GitHub reputation signals
agent-preflight check https://github.com/owner/name --json
```

`check` reads repository metadata only, so it works before anything is
downloaded. It uses the public GitHub API (60 requests/hour); set
`GITHUB_TOKEN` to raise the limit.

Exit codes: `0` no notable risk signals, `1` risk signals found, `2` usage error.

The scanner only reads files. It never executes, imports or builds anything
from the target, and it does not follow symbolic links.

## What this tool does not do

`agent-preflight` reports **risk signals**, not a guarantee of safety. A clean
result does not mean a skill is safe. Always review what you install.

## License

Licensed under the [Apache License 2.0](LICENSE).
