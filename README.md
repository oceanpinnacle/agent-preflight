<p align="center">
  <img src="docs/assets/banner.svg" alt="agent-preflight: look before your agent installs" width="100%">
</p>

<p align="center">
  <a href="https://github.com/oceanpinnacle/agent-preflight/actions/workflows/ci.yml"><img src="https://github.com/oceanpinnacle/agent-preflight/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&amp;logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/Claude%20Code-plugin-D97757" alt="Claude Code plugin">
</p>

<p align="center">
  <b>Before Claude Code installs a skill, plugin or GitHub repository, see who made it and what it runs by itself.</b><br>
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-what-it-detects">What it detects</a> ·
  <a href="#-command-line">Command line</a> ·
  <a href="#-silencing-false-positives">False positives</a> ·
  <a href="#-privacy">Privacy</a>
</p>

---

Claude Code can fetch skills, plugins and repositories straight from the
internet. Some of them start programs by themselves: when a session begins,
after every tool call, or as soon as a skill is opened. You rarely get to see
that before you say yes.

`agent-preflight` reads the repository in memory **before** the install and
shows you, inside Claude Code:

<p align="center">
  <img src="docs/assets/demo-hook.svg" alt="Before an install, agent-preflight shows who made a repository, how many files it checked and what runs without asking" width="90%">
</p>

If something looks risky, you are asked to confirm first.

> [!NOTE]
> Early development. Expect false positives and breaking changes.

## ✨ Highlights

- 👤 **Who made it**: person or organization, verified domain or not, age of the account and repository, stars.
- ⚙️ **What runs by itself**: hooks, MCP servers, commands inside skills, tools allowed without asking, install scripts, editor tasks.
- 🛑 **At the right moment**: shown before `git clone`, `npx skills add`, `gh skill install`, and `pip`/`npm` installs from GitHub run. Nothing to remember.
- 🕵️ **Repository reputation**: brand-new repos and owners, star inflation, look-alike names of well-known skill repos, open malware reports.
- 🔍 **Static scan**: hidden instructions, prompt injection, `curl`-to-shell, hidden payloads, credential theft; also inside archives and office documents.
- 📌 **Update pinning**: every installed skill is pinned by file hashes; updates are re-scanned, but only the files that changed.
- 🪶 **Tiny supply chain**: Python standard library only. Nothing to `pip install` for the hook.
- 🤝 **Never auto-approves**: Claude Code's normal permission prompts still apply.

## 🚀 Quick start

Requires Python 3.10+ on `PATH` as `python3` or `python`.

```text
/plugin install agent-preflight --marketplace oceanpinnacle/agent-preflight
```

Or in two steps:

```text
/plugin marketplace add oceanpinnacle/agent-preflight
/plugin install agent-preflight@agent-preflight
```

Ask before installing anything, in plain words ("is this repo safe to
install?"), or run the bundled skill directly:

```text
/agent-preflight:check owner/name
```

It checks the repository's reputation, clones it into a temporary folder
without running anything, scans it, and explains each finding.

To try it for one session from a local checkout:

```sh
claude --plugin-dir path/to/agent-preflight
```

### Examples

**1. Check a repository before you install it.** Ask Claude:

> Is obra/superpowers safe to install?

You get a verdict and an explanation of each finding, for its reputation and
for its files.

**2. Let the hook stop a blind install.** Ask Claude:

> Download https://example.com/install.sh with curl and pipe it into sh

The command would run a script nobody has read, so you are asked to confirm
first. Answer no: this is only a demonstration.

**3. Check a skill you already have.** Ask Claude, with your own path:

> Use agent-preflight to scan ~/.claude/skills/my-skill

## 🧭 How it works

Installing the plugin means you want it to step in: its hooks read the shell
commands Claude is about to run, and can ask you to confirm one or deny it.
They only judge commands that fetch code, match a high-confidence rule or
change the ignore list. To stop this, disable or uninstall the plugin.

```mermaid
flowchart LR
    A["Claude wants to run<br/>git clone / npx skills add / ..."] --> B{"agent-preflight<br/>PreToolUse"}
    B -- "no signals" --> C["Show who made it and what it runs,<br/>then the normal permission prompt"]
    B -- "risk signals" --> D["🟡 Ask you first"]
    B -- "strong signals" --> E["🔴 Deny and tell Claude why"]
    C --> F["Clone"]
    D --> F
    F --> G["PostToolUse<br/>scan the cloned files"]
    H["New session"] --> I["SessionStart<br/>audit installed skills by hash"]
```

| When | What happens |
|---|---|
| **Before a shell command** (`PreToolUse`, Bash and PowerShell) | Finds code the command is about to fetch from GitHub (`git clone`, `gh repo clone`, `npx skills add`, `gh skill install`, `claude plugin marketplace add`, `pip`/`npm`/`uvx` installs from GitHub), checks each repository's reputation, reads its files in memory, and shows you who made it and what it runs by itself. Also applies high-confidence rules to the command itself. Risk signals: you are asked to confirm. Strong signals in the command: it is denied and Claude is told why. |
| **After a `git clone`** (`PostToolUse`) | Statically scans the cloned directory, riskiest files first, and warns Claude and you before any of that code is used. If 45 seconds are not enough, it says so, shows what it found so far and asks Claude to run the full scan, which has no time limit. |
| **Session start** (`SessionStart`) | Audits installed skills and plugins (`~/.claude/skills`, `~/.claude/plugins`, `~/.codex/...`, the project's `.claude/skills`). New ones are scanned in full, updated ones only in the changed files. If 90 seconds are not enough, it names the ones it did not check and continues in the next session. |

| Verdict | Meaning |
|---|---|
| 🟢 **ALLOW** | Nothing above low severity. The hook only describes what is installed. |
| 🟡 **ASK** | Medium or high severity signals. You decide. |
| 🔴 **BLOCK** | Critical signals, such as credential access combined with an exfiltration endpoint. A command like this is denied. Files alone never cause a denial, because security documentation contains the same patterns: you are asked or warned instead. |

Reputation results are cached for 6 hours, so repeated installs from the same
repository do not call GitHub again. If GitHub is unreachable, its rate limit
is used up, or the hook itself fails, the command goes through (fail open),
and the hook pauses its GitHub lookups for a while instead of waiting on every
command. Set `AGENT_PREFLIGHT_OFFLINE=1` to skip all network lookups.

Slash commands such as `/plugin install` cannot be intercepted by hooks; the
session-start audit is what covers them. The first audit records a baseline
and can take a little while; later sessions only hash files (about a second).

## 🔎 What it detects

| Category | Examples | Rules |
|---|---|---|
| Hidden text | Unicode tag characters, bidi overrides, zero-width characters, instructions in HTML comments | `AP101`–`AP105` |
| Prompt injection | Overriding earlier instructions, hiding actions from the user, permission-bypass flags | `AP201`–`AP203` |
| Remote code | `curl`/`wget` piped to a shell, PowerShell download-and-run, decoded payload piped to a shell, code run straight from GitHub, password-protected downloads, unknown package registries | `AP301`–`AP306` |
| Obfuscation | `eval` of decoded or unpacked data, long base64 blobs, encoded PowerShell | `AP401`–`AP404` |
| Credentials | SSH keys, cloud and registry credentials, browser, keychain and wallet secrets | `AP501`–`AP502` |
| Exfiltration | Webhook and tunneling endpoints, raw IP URLs, sending all environment variables or a `.env` file | `AP601`–`AP604` |
| Persistence | Writes to agent instruction files, shell startup files, cron, launch agents, Run keys | `AP701`–`AP702` |
| Destructive | Recursive delete of the root or home directory, turning off malware protection | `AP801`–`AP803` |
| Not reviewable | Bundled executables, compiled Python, locked archives, files hidden in `.git`, links leading out of the folder, files that could not be fully scanned | `AP901`–`AP910` |
| Combined | Credential access **and** an exfiltration endpoint in the same unit | `AP990` |
| Reputation | Repo and owner age, star inflation, look-alike names, malware reports | `RP101`–`RP109` |

Archives and office documents are opened in memory and their contents checked
like other files. Text inside PDF files and images is not read, and an unknown
npm or PyPI package is not looked up: no finding does not mean safe.

Findings never quote the scanned content, so a malicious skill cannot smuggle
instructions back into your agent through the report.

### What runs by itself

Before an install, and in `scan`, you see what a repository, plugin or skill
runs, or is allowed to run, without asking you. This is not a risk signal and
does not change the verdict: many good plugins need it. It is what you should
know before you say yes.

```text
agent-preflight: Before installing acme/pdf-tools
Made by: acme (personal account, created 12 days ago); repository created 10 days ago, 3 stars
Files: 14 checked, no risk signals
Runs or is allowed without asking you:
- node setup.js (every time a session starts)
- MCP server "pdf": npx -y pdf-mcp (while the plugin is enabled)
- python info.py (before the skill is read)
```

It covers plugin hooks, MCP and language servers, monitors, commands inside
skills, `allowed-tools`, project settings, `npm` and `pip` install scripts,
and VS Code and dev container tasks. Commands are shortened: only the program
and arguments that look like paths, options or package names are shown.

## 💻 Command line

The plugin does not need this. To use the tool on its own, install it from a
copy of this repository:

```sh
git clone https://github.com/oceanpinnacle/agent-preflight
pip install ./agent-preflight
```

<p align="center">
  <img src="docs/assets/demo-scan.svg" alt="agent-preflight scan output with verdict BLOCK" width="90%">
</p>

```sh
agent-preflight scan path/to/skill          # human-readable report
agent-preflight scan --json path/to/skill   # machine-readable report
agent-preflight check owner/name            # GitHub reputation signals
agent-preflight check https://github.com/owner/name --json
agent-preflight audit                       # installed skills/plugins, pinned by hash
```

`check` reads repository metadata only, so it works before anything is
downloaded. It uses the public GitHub API anonymously (60 requests/hour, and
each check takes up to four) and never reads tokens from your environment.

Exit codes: `0` no notable risk signals, `1` risk signals found, `2` usage error.

The scanner only reads files. It never executes, imports or builds anything
from the target, and it does not follow symbolic links.

This repository's own rule definitions and test samples contain the patterns
the tool looks for. They are listed by SHA-256 in
`src/agent_preflight/known_files.json` and skipped only while their content is
byte-for-byte unchanged. After editing such a file, run
`uv run python scripts/update_known_files.py` (a test checks the list).

## 🔕 Silencing false positives

Your ignore list lives in your home directory (`~/.agent-preflight/ignore.json`,
or `$AGENT_PREFLIGHT_HOME`). It is **never** read from a repository or skill
being checked, so malicious code cannot ship its own exceptions.

```sh
agent-preflight ignore repo me/my-new-tool          # trust a repo's reputation signals (RPxxx)
agent-preflight ignore repo me/*                    # ... or every repo of an owner
agent-preflight ignore url https://example.com/install/   # trust an installer URL for curl-to-shell rules
agent-preflight ignore skill ~/.claude/skills/x --rule AP301   # accept a finding in an installed skill
agent-preflight ignore list
agent-preflight ignore remove 2
```

Entries are kept narrow on purpose:

- **Skill entries are pinned to the file's current content.** If the file
  changes, for example in an update, the finding comes back.
- **Repo entries only cover reputation signals.** Cloned code is still scanned.
- **URL entries need `https://`.** For shared hosts such as GitHub they need an
  owner and repository in the path, and every URL in a command must be trusted.
- **Hidden findings are counted in every report.** Use `--no-ignore` with
  `scan`, `check` or `audit` to see them.
- **The hook asks you before the agent can change the list.** A command that
  changes it always needs your confirmation.

Using the plugin without installing the command-line tool? Ask Claude to run
it for you; the hook will still ask you to confirm.

## 🔒 Privacy

No server, account or telemetry. The only data the tool sends is the name of
the GitHub repository being checked, and the branch or files it reads, to
GitHub. Results are stored on your computer. Details: [PRIVACY.md](PRIVACY.md).

## 🛟 Troubleshooting and support

- **Nothing seems to happen.** The hook is silent unless a command fetches code
  from GitHub or looks risky. Check that `python3 --version` or
  `python --version` prints 3.10 or later, and that the plugin is enabled in
  `/plugin`.
- **"Not checked" or "only 600 of 2,000 files".** Private repositories cannot be
  read, and very large ones only in part within the time limit. A skill that
  was not read in full needs your confirmation. After a clone, the files are
  scanned again without that limit on their number.
- **"Could not check reputation" or a rate limit message.** GitHub allows 60
  anonymous requests an hour. The hook resumes lookups by itself; `check`
  works again when the limit resets.
- **"Scan not finished" after a clone.** The repository is too large to scan
  while Claude waits. Let Claude run the full scan it was given, or run the
  command from the message yourself, before using the clone.
- **"Ran out of time" at session start.** Some installed skills or plugins were
  not checked. Ask Claude to run the full audit from the message before using
  them; those marked "too slow" are only checked that way.
- **A finding looks wrong.** See [Silencing false positives](#-silencing-false-positives),
  and please report it.

Questions, false positives and bugs: [open an issue](https://github.com/oceanpinnacle/agent-preflight/issues).
Vulnerabilities: report them privately, see [SECURITY.md](SECURITY.md).

## ⚠️ What this tool does not do

`agent-preflight` reports **risk signals**, not a guarantee of safety. A clean
result does not mean a skill is safe. Always review what you install.

## 📄 License

Licensed under the [Apache License 2.0](LICENSE).
