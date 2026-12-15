# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Report it privately
through GitHub instead:
[Report a vulnerability](https://github.com/oceanpinnacle/agent-preflight/security/advisories/new)
(the "Security" tab, then "Report a vulnerability").

Include what you found, how to reproduce it, and the version or commit you
tested. This is a small project maintained in spare time: expect an initial
reply within 7 days. Fixes are released as soon as practical, and you will be
credited in the advisory unless you prefer otherwise.

## What counts as a vulnerability

Report privately anything that lets an attacker:

- get code installed or run through Claude Code **without** the hook checking
  it, when the command is one the hook is meant to cover;
- make `agent-preflight` itself execute, import or build code from what it
  scans, or follow a symbolic link out of the scanned folder;
- change the user's ignore list, pin store or cache without the user's
  confirmation, or make the tool read an ignore list from scanned code;
- smuggle instructions to the agent through the tool's own reports;
- crash or hang the hook in a way that a malicious repository can trigger on
  purpose.

## What is better as a public issue

- **A malicious pattern the rules miss**, unless it reveals a general way to
  evade every rule. Detection is best effort; new rules are welcome.
- **False positives.**
- **Commands the hook does not understand yet**, such as a new package manager.

## Supported versions

Only the latest release and the `main` branch receive fixes.

## Scope reminder

`agent-preflight` reports risk signals, not a guarantee of safety. A clean
result does not mean a skill or repository is safe.
