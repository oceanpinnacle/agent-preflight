"""Reputation signals for a GitHub repository.

These checks look at metadata only (age, stars, owner, issues, name), so they
can run *before* anything is downloaded. Report messages only contain values
GitHub restricts to safe characters (names, numbers, dates), never free text
such as descriptions or issue titles, which an attacker controls.
"""

from __future__ import annotations

import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any

from agent_preflight.github import Client, GitHubError, RepoRef
from agent_preflight.models import Finding, Maker, Report, Severity

# Seed list of well-known agent skill / tool repositories that attackers
# imitate. Extend via pull requests.
KNOWN_REPOS: tuple[str, ...] = (
    "anthropics/skills",
    "anthropics/claude-code",
    "anthropics/claude-cookbooks",
    "openai/codex",
    "openai/skills",
    "vercel-labs/agent-skills",
    "vercel-labs/skills",
    "obra/superpowers",
    "browser-use/browser-use",
    "modelcontextprotocol/servers",
    "github/github-mcp-server",
    "microsoft/playwright-mcp",
    "upstash/context7",
)

MALWARE_ISSUE_QUERY = "malware OR malicious OR backdoor OR stealer OR trojan OR exfiltration"
SMALL_REPO_STARS = 100


def _parse_time(value: str) -> datetime:
    # Python 3.10's fromisoformat does not accept a trailing "Z".
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _age_days(value: str | None, now: datetime) -> float | None:
    if not value:
        return None
    return max((now - _parse_time(value)).total_seconds() / 86400, 0.0)


def _day(value: Any) -> str | None:
    return value[:10] if isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT[\d:]+Z", value) else None


def _normalize(name: str) -> str:
    return "".join(ch for ch in name.lower() if ch.isalnum())


def _edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Levenshtein distance, stopping early once it exceeds ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > limit:
            return limit + 1
        prev = cur
    return prev[-1]


def _similar(a: str, b: str) -> bool:
    na, nb = _normalize(a), _normalize(b)
    if na == nb:
        return True
    if min(len(na), len(nb)) >= 4 and (na in nb or nb in na):
        return True
    return _edit_distance(na, nb, limit=2) <= 2


def typosquat_target(repo: RepoRef) -> str | None:
    """Return the well-known repo this one imitates, if any."""
    full = repo.full_name.lower()
    for known in KNOWN_REPOS:
        if full == known.lower():
            return None
    for known in KNOWN_REPOS:
        k_owner, k_name = known.split("/")
        if repo.owner.lower() == k_owner.lower():
            continue  # same owner publishing another repo is not impersonation
        if _similar(repo.owner, k_owner) and _similar(repo.name, k_name):
            return known
    return None


def analyze(
    repo: RepoRef,
    repo_data: dict[str, Any],
    owner_data: dict[str, Any] | None,
    malware_issue_count: int | None,
    now: datetime,
) -> list[Finding]:
    """Turn GitHub metadata into findings. Pure function, easy to test."""
    findings: list[Finding] = []

    target = typosquat_target(repo)
    if target:
        findings.append(
            Finding("RP108", Severity.HIGH, f"Name closely imitates the well-known repository {target}")
        )

    repo_age = _age_days(repo_data.get("created_at"), now)
    if repo_age is not None:
        if repo_age < 7:
            findings.append(Finding("RP101", Severity.MEDIUM, f"Repository is very new ({repo_age:.0f} days old)"))
        elif repo_age < 30:
            findings.append(Finding("RP101", Severity.LOW, f"Repository is new ({repo_age:.0f} days old)"))

    if owner_data is not None:
        owner_age = _age_days(owner_data.get("created_at"), now)
        if owner_age is not None:
            if owner_age < 30:
                findings.append(Finding("RP102", Severity.MEDIUM, f"Owner account is very new ({owner_age:.0f} days old)"))
            elif owner_age < 90:
                findings.append(Finding("RP102", Severity.LOW, f"Owner account is new ({owner_age:.0f} days old)"))

    stars = int(repo_data.get("stargazers_count") or 0)
    if repo_age is not None and repo_age < 60 and stars >= 200:
        per_day = stars / max(repo_age, 1.0)
        if per_day >= 50:
            findings.append(
                Finding(
                    "RP103",
                    Severity.MEDIUM,
                    f"Unusually fast star growth ({stars} stars in {repo_age:.0f} days); stars may be inflated",
                )
            )

    if repo_data.get("fork"):
        parent = (repo_data.get("parent") or {}).get("full_name")
        where = f" of {parent}" if parent else ""
        findings.append(
            Finding("RP104", Severity.INFO, f"Repository is a fork{where}; prefer the original unless you trust this fork")
        )

    if repo_data.get("archived"):
        findings.append(Finding("RP105", Severity.LOW, "Repository is archived (no longer maintained)"))

    if not repo_data.get("license"):
        findings.append(Finding("RP106", Severity.INFO, "Repository has no detectable license"))

    if malware_issue_count is None:
        findings.append(Finding("RP109", Severity.INFO, "Issue search unavailable; malware reports were not checked"))
    elif malware_issue_count > 0:
        # Keyword matches are noisy: popular repos collect security discussions,
        # scanner bots and false-positive reports, and anyone can open an issue.
        # Treat them as a pointer for review, weighted up only for small repos.
        query = urllib.parse.quote_plus(f"is:issue is:open {MALWARE_ISSUE_QUERY}")
        findings.append(
            Finding(
                "RP107",
                Severity.MEDIUM if stars < SMALL_REPO_STARS else Severity.LOW,
                f"{malware_issue_count} open issue(s) mention malware or similar terms; review them: "
                f"{repo.url}/issues?q={query}",
            )
        )

    return findings


def check_repo(repo: RepoRef, client: Client, now: datetime | None = None) -> Report:
    """Fetch metadata and build a report. Raises GitHubError if the repo itself can't be read."""
    now = now or datetime.now(timezone.utc)
    repo_data = client.get_json(f"/repos/{repo.owner}/{repo.name}")

    # GitHub may redirect renamed repos; report on the canonical name.
    canonical = repo_data.get("full_name")
    if isinstance(canonical, str) and "/" in canonical and canonical.lower() != repo.full_name.lower():
        owner, name = canonical.split("/", 1)
        repo = RepoRef(owner, name)

    owner_data: dict[str, Any] | None
    try:
        owner_data = client.get_json(f"/users/{repo.owner}")
    except GitHubError:
        owner_data = None

    issue_count: int | None
    try:
        result = client.get_json(
            "/search/issues",
            {"q": f"repo:{repo.full_name} is:issue is:open {MALWARE_ISSUE_QUERY}", "per_page": "1"},
        )
        issue_count = int(result.get("total_count", 0))
    except (GitHubError, ValueError, TypeError):
        issue_count = None

    is_organization = (owner_data or repo_data.get("owner") or {}).get("type") == "Organization"
    verified = False
    if is_organization:
        try:
            verified = client.get_json(f"/orgs/{repo.owner}").get("is_verified") is True
        except (GitHubError, AttributeError):
            pass

    report = Report(target=repo.url)
    report.maker = Maker(
        owner=repo.owner,
        is_organization=is_organization,
        verified=verified,
        owner_created=_day((owner_data or {}).get("created_at")),
        repo_created=_day(repo_data.get("created_at")),
        stars=int(repo_data.get("stargazers_count") or 0),
    )
    report.extend(analyze(repo, repo_data, owner_data, issue_count, now))
    return report
