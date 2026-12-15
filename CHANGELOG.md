# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-15

### Added

- Before Claude clones or installs a GitHub repository, the hook now reads it
  in memory and shows who made it, what it runs by itself and whether its
  files have risk signals. Nothing is written to disk. A skill or package with
  high-severity signals, or one that could not be read in full, needs your
  confirmation; clones are only described, because they are scanned again
  before use. Files that a repository leaves out of its GitHub archive are
  found and read too.
- `check` shows who made a repository.
- Files that are not plain text are no longer skipped in silence. Archives and
  office documents are opened in memory and their contents checked; compiled
  Python, password-protected archives and files hidden in a `.git` folder are
  reported (`AP908`-`AP910`).
- New rules for attacks described in public reports: code run straight from a
  GitHub repository (`AP304`), downloads with a password that hides them from
  scanners (`AP305`), packages from an unknown registry (`AP306`), code that is
  unpacked and then run (`AP404`), sending all environment variables or a
  `.env` file away (`AP603`, `AP604`), and turning off malware protection
  (`AP802`, `AP803`).
- Commands split over several lines with a backslash are checked as one.
- The new rules were tuned on 24,452 public skills: turning malware protection
  on, a repository that runs its own code and large data files in archives are
  not reported, and code from GitHub at a fixed version is only listed.
- `gh skill install` and `npx github:owner/repo` are checked before they run.
- `scan` lists what runs, or is allowed to run, without asking you: plugin
  hooks, MCP and language servers, monitors, commands inside skills,
  `allowed-tools`, project settings, install scripts, and VS Code and dev
  container tasks. The list is information and does not change the verdict.
- The post-clone scan now says when it could not finish. It scans the riskiest
  files first, stops itself after 45 seconds, reports what it found so far,
  and asks Claude to run the full scan, which has no time limit. Before this,
  Claude Code killed the hook after 60 seconds and nothing was reported.
- The session-start audit does the same after 90 seconds. It keeps the results
  so far, names the skills and plugins it did not check, and continues in the
  next session. One that is too slow on its own is set aside, so it cannot stop
  the others from being checked, and is named in every session until
  `agent-preflight audit` has checked it.

### Changed

- `scan` reads every file. The limits of 5,000 files and 2 MB per file now
  apply only to the session-start audit; a single text file is read up to
  64 MB.
- A scan that skipped something because of a limit (`AP903`, `AP905`) is no
  longer a pass: the verdict is at least ASK.
- Scans are faster: a rule is skipped when the words it needs are not in the
  file. The findings are the same.
- Fewer false positives, based on a scan of 3,866 public skills:
  - `AP301` no longer flags downloads that are only read as data, such as
    `curl ... | python3 -m json.tool`. Inline code that could run the
    download is still flagged.
  - `AP104` now needs a hidden comment to address the agent, ask for an action,
    or mention a link or secrets. Other hidden instructions are reported at low
    severity as the new `AP105`.
  - `AP701` ignores commands that only read agent files, statements that they
    are not written, and files whose names only end the same way.

### Fixed

- After an update of this tool, skills and plugins that were already installed
  are checked again with the new rules. Before, this only happened when their
  files changed.
- Credential theft (`AP990`) is no longer reported when one half of the evidence
  is only in test code.
- `npx skills add` was not recognized when the source named a skill, folder or
  branch, such as `owner/repo@skill` or `owner/repo/folder`.
- A file with many unclosed HTML comments could slow a scan down enough for the
  hook to time out.

## [0.1.1] - 2026-12-15

### Added

- `PRIVACY.md`, and README sections with examples, privacy, troubleshooting
  and support.

### Changed

- GitHub lookups are always anonymous. `GITHUB_TOKEN` and `GH_TOKEN` are no
  longer read from the environment.

### Fixed

- The hook now also asks before the ignore list is changed through the
  plugin's own launcher (`scripts/cli.py`) when the command does not contain
  the tool's name.

## [0.1.0] - 2026-12-14

First release.

### Claude Code plugin

- **Install interception** (`PreToolUse`, Bash and PowerShell): finds code a
  command is about to fetch from GitHub (`git clone`, `gh repo clone`,
  `npx skills add`, `claude plugin marketplace add`, `pip`/`npm`/`uvx`
  installs from GitHub) and checks it before it runs. Risky commands need your
  confirmation; strong signals are denied. The hook never auto-approves.
- **Post-clone scan** (`PostToolUse`): scans a freshly cloned repository and
  warns before its code is used.
- **Installed skill audit** (`SessionStart`): pins every installed skill and
  plugin by file hashes, scans new ones in full and updated ones only in the
  changed files. Covers `/plugin install`, which hooks cannot see.
- **`/agent-preflight:check`** skill to check a repository or folder on demand.

### Checks

- Static rules for hidden text, prompt injection, download-and-run, obfuscation,
  credential access, exfiltration endpoints, persistence and destructive
  commands, plus a combined credential-theft signal.
- GitHub reputation signals: repository and owner age, star inflation,
  look-alike names of well-known skill repositories, open malware reports,
  archived and unlicensed repositories.
- Reports never quote scanned content.

### Command line

- `agent-preflight scan`, `check`, `audit` and `ignore`, with JSON output and
  stable exit codes.
- A user-owned ignore list for false positives, never read from scanned code.
  Skill entries are pinned to file content.

### Other

- Reputation results are cached for 6 hours; GitHub lookups pause while the
  rate limit is used up or GitHub is unreachable.
- Standard library only; Python 3.10 or later.

[Unreleased]: https://github.com/oceanpinnacle/agent-preflight/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/oceanpinnacle/agent-preflight/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/oceanpinnacle/agent-preflight/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/oceanpinnacle/agent-preflight/releases/tag/v0.1.0
