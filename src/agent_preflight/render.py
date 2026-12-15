"""Turn a report into human-readable text or JSON."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict
from datetime import date, datetime, timezone

from agent_preflight.models import AutoRun, Maker, Report, safe_name

DISCLAIMER = "A clean result is not a guarantee of safety. Review what you install."
MAX_AUTORUNS_PER_GROUP = 10


def render_text(report: Report) -> str:
    lines = [f"agent-preflight: {report.target}"]
    ordered = sorted(report.findings, key=lambda f: (-f.severity, f.file or "", f.line or 0))
    for f in ordered:
        loc = f.location() or "-"
        lines.append(f"  [{str(f.severity).upper():8}] {f.rule_id}  {loc}  {f.message}")

    if report.maker:
        lines.append(f"Made by: {describe_maker(report.maker)}")
    lines.extend(render_autoruns(report.autoruns))

    counts = Counter(f.severity for f in report.findings)
    if counts:
        summary = ", ".join(f"{counts[s]} {s}" for s in sorted(counts, reverse=True))
        lines.append(f"Verdict: {str(report.verdict).upper()} ({len(report.findings)} findings: {summary})")
    else:
        lines.append("Verdict: ALLOW (no risk signals found)")
    if report.suppressed:
        lines.append(f"{report.suppressed} finding(s) hidden by your ignore list (see: agent-preflight ignore list)")
    lines.append(DISCLAIMER)
    return "\n".join(lines)


def describe_maker(maker: Maker, today: date | None = None) -> str:
    """One line of facts about who made a repository."""
    today = today or datetime.now(timezone.utc).date()

    def since(day: str | None) -> str:
        if day is None:
            return "created on an unknown date"
        days = max((today - date.fromisoformat(day)).days, 0)
        age = f"{days} day{'' if days == 1 else 's'}" if days < 60 else f"{days // 30} months" if days < 730 else f"{days // 365} years"
        return f"created {age} ago"

    if maker.is_organization:
        kind = "organization with a verified domain" if maker.verified else "organization, domain not verified"
    else:
        kind = "personal account"
    stars = f"{maker.stars:,} star{'' if maker.stars == 1 else 's'}"
    return f"{maker.owner} ({kind}, {since(maker.owner_created)}); repository {since(maker.repo_created)}, {stars}"


def render_autoruns(autoruns: list[AutoRun]) -> list[str]:
    """Lines that list what runs without being asked, grouped by when."""
    if not autoruns:
        return []
    groups: dict[str, list[AutoRun]] = {}
    for a in autoruns:
        groups.setdefault(a.when, []).append(a)
    lines = ["Runs or is allowed without asking you:"]
    for when, group in groups.items():
        lines.append(f"  {when}:")
        lines.extend(f"    {a.what}  ({safe_name(a.file)})" for a in group[:MAX_AUTORUNS_PER_GROUP])
        if len(group) > MAX_AUTORUNS_PER_GROUP:
            lines.append(f"    ... and {len(group) - MAX_AUTORUNS_PER_GROUP} more")
    return lines


def brief_autoruns(autoruns: list[AutoRun], limit: int = 5) -> list[str]:
    """The same list in few lines, for messages: one line for each command."""
    if not autoruns:
        return []
    groups: dict[str, list[str]] = {}
    for a in autoruns:
        moments = groups.setdefault(a.what, [])
        if a.when not in moments:
            moments.append(a.when)
    lines = ["Runs or is allowed without asking you:"]
    for what, moments in list(groups.items())[:limit]:
        more = f" and {len(moments) - 2} more" if len(moments) > 2 else ""
        lines.append(f"- {what} ({', '.join(moments[:2])}{more})")
    if len(groups) > limit:
        lines.append(f"- ... and {len(groups) - limit} more")
    return lines


def render_json(report: Report) -> str:
    top = report.max_severity
    payload = {
        "target": report.target,
        "verdict": str(report.verdict),
        "max_severity": str(top) if top is not None else None,
        "ignored": report.suppressed,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": str(f.severity),
                "message": f.message,
                "file": f.file,
                "line": f.line,
            }
            for f in report.findings
        ],
        "maker": asdict(report.maker) if report.maker else None,
        "autoruns": [{"when": a.when, "what": a.what, "file": a.file} for a in report.autoruns],
    }
    return json.dumps(payload, indent=2)
