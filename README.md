# agent-preflight

[![CI](https://github.com/oceanpinnacle/agent-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/oceanpinnacle/agent-preflight/actions/workflows/ci.yml)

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

## Install as a Claude Code plugin

Requires Python 3.10+ on `PATH` as `python3` or `python`. No packages are
installed; the hook runs straight from the plugin directory.

```text
/plugin install agent-preflight --marketplace oceanpinnacle/agent-preflight
```

Or in two steps:

```text
/plugin marketplace add oceanpinnacle/agent-preflight
/plugin install agent-preflight@agent-preflight
```

To try it for one session from a local checkout:

```sh
claude --plugin-dir path/to/agent-preflight
```

### What the hook does

| When | What happens |
|---|---|
| Before a Bash command (`PreToolUse`) | Finds code the command is about to fetch from GitHub (`git clone`, `gh repo clone`, `npx skills add`, `claude plugin marketplace add`, `pip`/`npm`/`uvx` installs from GitHub), checks each repository's reputation, and applies high-confidence rules to the command itself (`curl \| sh`, decoded payloads piped to a shell, ...). Risk signals → you are asked to confirm. Strong signals → the command is denied and Claude is told why. |
| After a `git clone` (`PostToolUse`) | Statically scans the cloned directory and warns Claude and you before any of that code is used. |
| Session start (`SessionStart`) | Audits installed skills and plugins (`~/.claude/skills`, `~/.claude/plugins`, `~/.codex/...`, the project's `.claude/skills`). Each one is pinned by file hashes; new ones are scanned in full, updated ones only in the changed files. Risky new or updated skills are reported to Claude and you. |

The hook never auto-approves anything: when it finds nothing, it stays silent
and Claude Code's normal permission prompts apply. If GitHub is unreachable or
the hook itself fails, it lets the command through (fail open). Set
`AGENT_PREFLIGHT_OFFLINE=1` to skip all network lookups.

Slash commands such as `/plugin install` cannot be intercepted by hooks; the
session-start audit is what covers them. The first audit records a baseline
and can take a little while; later sessions only hash files (about a second).

## Command-line usage

```sh
agent-preflight scan path/to/skill          # human-readable report
agent-preflight scan --json path/to/skill   # machine-readable report
agent-preflight check owner/name            # GitHub reputation signals
agent-preflight check https://github.com/owner/name --json
agent-preflight audit                       # installed skills/plugins, pinned by hash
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
