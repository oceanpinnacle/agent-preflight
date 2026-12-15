"""Core data types shared by every check.

A check never says a target is "safe". It only reports findings (risk
signals). The report's verdict is derived from the most severe finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


def safe_name(name: str) -> str:
    """A file name on one line, without control characters, for people to read."""
    name = "".join(c if c.isprintable() else "?" for c in name)
    return name if len(name) <= 160 else f"...{name[-157:]}"


class Severity(IntEnum):
    """How serious a finding is. Ordered so that ``max()`` works."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()


class Verdict(IntEnum):
    """What the caller (CLI or hook) should do with a target."""

    ALLOW = 0  # no notable risk signals found (NOT a safety guarantee)
    ASK = 1  # risk signals found; a human should confirm
    BLOCK = 2  # strong risk signals; do not install

    def __str__(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class AutoRun:
    """One thing that runs, or is allowed to run, without a question (see ``autorun.py``)."""

    when: str
    what: str
    file: str


@dataclass(frozen=True)
class Finding:
    """A single risk signal produced by a check."""

    rule_id: str
    severity: Severity
    message: str
    file: str | None = None
    line: int | None = None

    def location(self) -> str:
        if self.file is None:
            return ""
        name = safe_name(self.file)
        return f"{name}:{self.line}" if self.line is not None else name

    def to_dict(self) -> dict[str, Any]:
        """JSON-friendly form for the pin store and caches."""
        return {"rule_id": self.rule_id, "severity": int(self.severity), "message": self.message,
                "file": self.file, "line": self.line}

    @classmethod
    def from_dict(cls, d: Any) -> Finding | None:
        """Inverse of ``to_dict``; None for anything malformed."""
        try:
            return cls(d["rule_id"], Severity(int(d["severity"])), d["message"], d.get("file"), d.get("line"))
        except (KeyError, ValueError, TypeError, AttributeError):
            return None


@dataclass(frozen=True)
class Maker:
    """Who is behind a repository: plain facts from GitHub, no judgement."""

    owner: str
    is_organization: bool
    verified: bool  # GitHub confirmed that the organization owns its domain
    owner_created: str | None  # dates as YYYY-MM-DD
    repo_created: str | None
    stars: int

    @classmethod
    def from_dict(cls, d: Any) -> Maker | None:
        try:
            return cls(**d)
        except TypeError:
            return None


@dataclass
class Report:
    """All findings for one target (a local path or a repository URL)."""

    target: str
    findings: list[Finding] = field(default_factory=list)
    # Findings hidden by the user's ignore list (counted so nothing vanishes silently).
    suppressed: int = 0
    # What runs without being asked. Information for the user, not a risk signal.
    autoruns: list[AutoRun] = field(default_factory=list)
    maker: Maker | None = None

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def extend(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    @property
    def verdict(self) -> Verdict:
        top = self.max_severity
        if top is None or top <= Severity.LOW:
            return Verdict.ALLOW
        if top >= Severity.CRITICAL:
            return Verdict.BLOCK
        return Verdict.ASK
