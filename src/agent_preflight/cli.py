"""Command-line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from agent_preflight import __version__
from agent_preflight.github import Client, GitHubClient, GitHubError, parse_repo
from agent_preflight.ignore import IgnoreError, IgnoreList, unit_key
from agent_preflight.models import Report, Verdict
from agent_preflight.render import render_json, render_text
from agent_preflight.reputation import check_repo
from agent_preflight.scanner import MAX_FILE_BYTES, MAX_FILES, scan_path

# Exit codes are part of the public interface (scripts and CI rely on them).
EXIT_OK = 0
EXIT_RISK = 1
EXIT_USAGE = 2  # bad arguments, or the target could not be checked at all


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-preflight",
        description="Pre-install safety checks for AI agent skills and GitHub repositories.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    scan = sub.add_parser("scan", help="statically scan a local skill or repository directory")
    scan.add_argument("path", help="directory (or single file) to scan")
    scan.add_argument("--json", action="store_true", help="print the report as JSON")
    scan.add_argument("--no-ignore", action="store_true", help="show findings hidden by your ignore list")

    check = sub.add_parser("check", help="check a GitHub repository's reputation signals")
    check.add_argument("repo", help="GitHub URL or owner/name")
    check.add_argument("--json", action="store_true", help="print the report as JSON")
    check.add_argument("--no-ignore", action="store_true", help="show findings hidden by your ignore list")

    aud = sub.add_parser("audit", help="audit installed skills and plugins and pin their hashes")
    aud.add_argument("--project", default=".", help="project directory whose .claude/skills to include (default: .)")
    aud.add_argument("--root", action="append", help="directory to audit instead of the defaults (repeatable)")
    aud.add_argument("--store", help="pin store file (default: ~/.agent-preflight/pins.json)")
    aud.add_argument("--json", action="store_true", help="print the results as JSON")
    aud.add_argument("--no-ignore", action="store_true", help="show findings hidden by your ignore list")

    ign = sub.add_parser(
        "ignore",
        help="silence false positives (your own list in ~/.agent-preflight, never read from scanned code)",
        description=(
            "Manage your ignore list. It is stored in your home directory "
            "(~/.agent-preflight/ignore.json, or $AGENT_PREFLIGHT_HOME) and is never read from a scanned "
            "repository or skill."
        ),
    )
    isub = ign.add_subparsers(dest="ignore_command", metavar="<action>")
    i_repo = isub.add_parser("repo", help="trust a repository's reputation signals (RPxxx)")
    i_repo.add_argument("repo", help="owner/name, a GitHub URL, or owner/* for every repository of an owner")
    i_repo.add_argument("--rule", action="append", default=[], help="only this rule, e.g. RP101 (repeatable)")
    i_url = isub.add_parser("url", help="trust an https installer URL prefix for download-and-run rules (AP301, AP302)")
    i_url.add_argument("prefix", help="for example https://example.com/install/")
    i_skill = isub.add_parser(
        "skill", help="accept a rule in an installed skill or plugin, pinned to its current content"
    )
    i_skill.add_argument("path", help="the skill or plugin directory")
    i_skill.add_argument("--rule", action="append", required=True, help="rule to accept, e.g. AP301 (repeatable)")
    i_skill.add_argument("--file", help="only in this file (path relative to the skill directory)")
    isub.add_parser("list", help="show the ignore list")
    i_rm = isub.add_parser("remove", help="remove an entry by its number in 'ignore list'")
    i_rm.add_argument("number", type=int)

    sub.add_parser("hook", help="run as a Claude Code hook (reads the hook event JSON on stdin)")

    return parser


def _emit(report: Report, *, as_json: bool) -> int:
    print(render_json(report) if as_json else render_text(report))
    return EXIT_OK if report.verdict is Verdict.ALLOW else EXIT_RISK


def _unit_hashes(path: str) -> dict[str, str]:
    from agent_preflight.pinning import hash_file
    from agent_preflight.scanner import walk_files

    files, _ = walk_files(Path(path))
    return {rel: hash_file(p) for p, rel in files}


def _cmd_scan(path: str, *, as_json: bool, use_ignore: bool = True) -> int:
    try:
        report = scan_path(path)
    except FileNotFoundError:
        print(f"agent-preflight: path not found: {path}", file=sys.stderr)
        return EXIT_USAGE
    if use_ignore and Path(path).is_dir():
        ignore = IgnoreList.load()
        if ignore.has_skill_entries(path):
            ignore.apply_to_unit(report, path, _unit_hashes(path))
    return _emit(report, as_json=as_json)


def _cmd_check(spec: str, *, as_json: bool, client: Client | None = None, use_ignore: bool = True) -> int:
    repo = parse_repo(spec)
    if repo is None:
        print("agent-preflight: not a GitHub repository (expected owner/name or a github.com URL)", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = check_repo(repo, client or GitHubClient())
    except GitHubError as exc:
        print(f"agent-preflight: {repo.full_name}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if use_ignore:
        IgnoreList.load().apply_to_repo(report, repo.full_name)
    return _emit(report, as_json=as_json)


def _cmd_audit(args: argparse.Namespace) -> int:
    from agent_preflight.pinning import PinStore, audit, default_roots, default_store_path

    roots = [Path(r) for r in args.root] if args.root else default_roots(args.project)
    store = PinStore.load(Path(args.store) if args.store else default_store_path())
    try:
        results = audit(roots, store)
    finally:
        store.save()  # keep what was checked even when interrupted
    if not args.no_ignore:
        ignore = IgnoreList.load()
        for r in results:
            ignore.apply_to_unit(r.report, r.path, store.units.get(unit_key(r.path), {}).get("files", {}))

    if args.json:
        payload = [
            {"path": r.path, "status": r.status, "changed_files": r.changed_files, "report": json.loads(render_json(r.report))}
            for r in results
        ]
        print(json.dumps(payload, indent=2))
    else:
        for r in results:
            print(f"[{r.status}] {render_text(r.report).splitlines()[0]}")
            for line in render_text(r.report).splitlines()[1:-1]:
                print(f"  {line}")
        risky = sum(r.report.verdict is not Verdict.ALLOW for r in results)
        print(f"{len(results)} skills/plugins audited, {risky} with risk signals.")
        print("A clean result is not a guarantee of safety. Review what you install.")
    return EXIT_RISK if any(r.report.verdict is not Verdict.ALLOW for r in results) else EXIT_OK


def _cmd_ignore(args: argparse.Namespace) -> int:
    ignore = IgnoreList.load()
    action = args.ignore_command
    try:
        if action == "repo":
            added = ignore.add_repo(args.repo, args.rule)
        elif action == "url":
            added = ignore.add_url(args.prefix)
        elif action == "skill":
            added = _ignore_skill(ignore, args)
        elif action == "remove":
            entry = ignore.remove(args.number)
            ignore.save()
            print(f"Removed: {ignore.describe(entry)}")
            return EXIT_OK
        else:  # "list" or no action
            if not ignore.entries:
                print(f"The ignore list is empty ({ignore.path}).")
            for number, entry in enumerate(ignore.entries, 1):
                print(f"{number:>3}. {ignore.describe(entry)}")
            return EXIT_OK
    except IgnoreError as exc:
        print(f"agent-preflight: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if added:
        ignore.save()
        if action != "skill":
            print(f"Added: {ignore.describe(ignore.entries[-1])}")
        print(f"Saved to {ignore.path}")
    else:
        print("Already in the ignore list.")
    return EXIT_OK


def _resolve_unit(path: str) -> str:
    """The skill or plugin directory that ``path`` names or contains.

    Entries are keyed by the unit directory the audit uses, so a parent
    directory (a marketplace or version folder) must be narrowed down to it.
    """
    from agent_preflight.pinning import discover_units

    directory = Path(path)
    if not directory.is_dir():
        raise IgnoreError(f"not a directory: {path}")
    units = discover_units([directory])
    if not units:
        raise IgnoreError(f"no skill (SKILL.md) or plugin (.claude-plugin/plugin.json) found in {path}")
    if len(units) > 1:
        listed = "\n  ".join(str(u) for u in units)
        raise IgnoreError(f"{path} contains several skills/plugins; name one of them:\n  {listed}")
    if units[0].resolve() != directory.resolve():
        print(f"Using {units[0]}")
    return str(units[0])


def _ignore_skill(ignore: IgnoreList, args: argparse.Namespace) -> bool:
    from agent_preflight.ignore import check_rule

    path = _resolve_unit(args.path)
    rules = {check_rule(r) for r in args.rule}
    hashes = _unit_hashes(path)
    if rules <= {"AP903", "AP905"}:  # limits of the session-start audit; a full scan has neither
        report = scan_path(path, max_files=MAX_FILES, max_bytes=MAX_FILE_BYTES)
    else:
        report = scan_path(path)
    matches = {
        (f.rule_id, f.file): f
        for f in report.findings
        if f.rule_id in rules and (args.file is None or f.file == args.file.replace("\\", "/"))
    }
    if not matches:
        raise IgnoreError(f"no {', '.join(sorted(rules))} findings in {path}; nothing to ignore")
    added = False
    for finding in matches.values():
        if ignore.add_finding(path, finding, hashes):
            added = True
            print(f"Ignoring {finding.rule_id} in {finding.file or '(whole unit)'} until it changes.")
    return added


def main(argv: list[str] | None = None, *, client: Client | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help(sys.stderr)
        return EXIT_USAGE

    if args.command == "scan":
        return _cmd_scan(args.path, as_json=args.json, use_ignore=not args.no_ignore)
    if args.command == "check":
        return _cmd_check(args.repo, as_json=args.json, client=client, use_ignore=not args.no_ignore)
    if args.command == "ignore":
        return _cmd_ignore(args)

    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "hook":
        from agent_preflight.hook import run

        return run()

    print(f"agent-preflight: unknown command '{args.command}'", file=sys.stderr)
    return EXIT_USAGE
