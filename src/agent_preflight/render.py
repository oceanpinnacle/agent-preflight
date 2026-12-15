"""Turn a report into human-readable text or JSON."""

from __future__ import annotations

import json
from collections import Counter

from agent_preflight.models import AutoRun, Report

DISCLAIMER = "A clean result is not a guarantee of safety. Review what you install."
MAX_AUTORUNS_PER_GROUP = 10


def render_text(report: Report) -> str:
    lines = [f"agent-preflight: {report.target}"]
    ordered = sorted(report.findings, key=lambda f: (-f.severity, f.file or "", f.line or 0))
    for f in ordered:
        loc = f.location() or "-"
        lines.append(f"  [{str(f.severity).upper():8}] {f.rule_id}  {loc}  {f.message}")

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
        lines.extend(f"    {a.what}  ({a.file})" for a in group[:MAX_AUTORUNS_PER_GROUP])
        if len(group) > MAX_AUTORUNS_PER_GROUP:
            lines.append(f"    ... and {len(group) - MAX_AUTORUNS_PER_GROUP} more")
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
        "autoruns": [{"when": a.when, "what": a.what, "file": a.file} for a in report.autoruns],
    }
    return json.dumps(payload, indent=2)
