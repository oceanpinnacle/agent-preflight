"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys

from agent_preflight import __version__
from agent_preflight.github import Client, GitHubClient, GitHubError, parse_repo
from agent_preflight.models import Report, Verdict
from agent_preflight.render import render_json, render_text
from agent_preflight.reputation import check_repo
from agent_preflight.scanner import scan_path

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

    check = sub.add_parser("check", help="check a GitHub repository's reputation signals")
    check.add_argument("repo", help="GitHub URL or owner/name")
    check.add_argument("--json", action="store_true", help="print the report as JSON")

    sub.add_parser("hook", help="run as a Claude Code hook (reads the hook event JSON on stdin)")

    return parser


def _emit(report: Report, *, as_json: bool) -> int:
    print(render_json(report) if as_json else render_text(report))
    return EXIT_OK if report.verdict is Verdict.ALLOW else EXIT_RISK


def _cmd_scan(path: str, *, as_json: bool) -> int:
    try:
        report = scan_path(path)
    except FileNotFoundError:
        print(f"agent-preflight: path not found: {path}", file=sys.stderr)
        return EXIT_USAGE
    return _emit(report, as_json=as_json)


def _cmd_check(spec: str, *, as_json: bool, client: Client | None = None) -> int:
    repo = parse_repo(spec)
    if repo is None:
        print("agent-preflight: not a GitHub repository (expected owner/name or a github.com URL)", file=sys.stderr)
        return EXIT_USAGE
    try:
        report = check_repo(repo, client or GitHubClient())
    except GitHubError as exc:
        print(f"agent-preflight: {repo.full_name}: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return _emit(report, as_json=as_json)


def main(argv: list[str] | None = None, *, client: Client | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help(sys.stderr)
        return EXIT_USAGE

    if args.command == "scan":
        return _cmd_scan(args.path, as_json=args.json)
    if args.command == "check":
        return _cmd_check(args.repo, as_json=args.json, client=client)

    if args.command == "hook":
        from agent_preflight.hook import run

        return run()

    print(f"agent-preflight: unknown command '{args.command}'", file=sys.stderr)
    return EXIT_USAGE
