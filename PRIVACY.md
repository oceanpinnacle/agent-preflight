# Privacy policy

Last updated: 2026-12-15

`agent-preflight` runs on your computer. It has no server, account, telemetry
or analytics, and its maintainers receive no data from it.

## What is sent, and to whom

To look up a repository's reputation, the tool calls the public GitHub API
(`https://api.github.com`) anonymously. This happens when a command is about to
fetch code from a GitHub repository, or when you run `check`.

- **Sent:** the repository's owner and name, a fixed search phrase for malware
  reports, and the tool's name and version. As with any web request, GitHub
  also sees your IP address.
- **Never sent by the tool:** your commands, prompts, conversation, file
  contents, file paths or credentials.

GitHub handles these requests under the
[GitHub Privacy Statement](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement).
Set `AGENT_PREFLIGHT_OFFLINE=1` to turn off the hook's lookups.

Findings (rule names, short fixed messages, repository names, file paths and
line numbers) are shown to you and to Claude, so they become part of your
Claude session like any other tool output. They never quote the scanned files.

When you use the `/agent-preflight:check` skill, Claude also runs `git clone`
to download the repository you asked about from GitHub.

## What is stored on your computer

| File | Contents |
|---|---|
| `pins.json` | Paths, file names, file hashes, findings and last scan time of installed skills and plugins |
| `reputation-cache.json` | Names, findings and check time of up to 500 repositories; results are reused for 6 hours |
| `ignore.json` | The exceptions you added |

The plugin keeps the first two in its Claude Code data folder. `ignore.json`,
and all three when the tool runs outside the plugin, are in
`~/.agent-preflight` (or `$AGENT_PREFLIGHT_HOME`). The hook reads the shell
commands it checks in memory and does not store them.

These files stay until you delete them, which you can do at any time.
Deleting `ignore.json` removes your exceptions; the other two are rebuilt.

## Changes and contact

Changes to this policy are recorded in this repository's history. Ask
questions in a [GitHub issue](https://github.com/oceanpinnacle/agent-preflight/issues),
or report a sensitive matter privately as described in [SECURITY.md](SECURITY.md).
