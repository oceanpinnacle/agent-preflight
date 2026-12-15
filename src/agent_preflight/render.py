"""Turn a report into human-readable text or JSON."""

from __future__ import annotations

import json
from collections import Counter

from agent_preflight.models import Report

DISCLAIMER = "A clean result is not a guarantee of safety. Review what you install."


def render_text(report: Report) -> str:
    lines = [f"agent-preflight: {report.target}"]
    ordered = sorted(report.findings, key=lambda f: (-f.severity, f.file or "", f.line or 0))
    for f in ordered:
        loc = f.location() or "-"
        lines.append(f"  [{str(f.severity).upper():8}] {f.rule_id}  {loc}  {f.message}")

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
    }
    return json.dumps(payload, indent=2)
