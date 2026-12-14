"""Command-line entry point."""

from __future__ import annotations

import argparse
import sys

from agent_preflight import __version__

# Exit codes are part of the public interface (scripts and CI rely on them).
EXIT_OK = 0
EXIT_RISK = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-preflight",
        description="Pre-install safety checks for AI agent skills and GitHub repositories.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    scan = sub.add_parser("scan", help="statically scan a local skill or repository directory")
    scan.add_argument("path", help="directory to scan")

    check = sub.add_parser("check", help="check a GitHub repository's reputation signals")
    check.add_argument("repo", help="GitHub URL or owner/name")

    sub.add_parser("hook", help="run as a Claude Code PreToolUse hook (reads JSON on stdin)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help(sys.stderr)
        return EXIT_USAGE

    print(f"agent-preflight: '{args.command}' is not implemented yet", file=sys.stderr)
    return EXIT_USAGE
