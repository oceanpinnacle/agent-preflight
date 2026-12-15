"""Minimal GitHub REST client (standard library only).

Only talks to https://api.github.com. A token is read from GITHUB_TOKEN or
GH_TOKEN if present (raises the rate limit from 60 to 5000 requests/hour)
and is never logged or printed.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

from agent_preflight import __version__

API_ROOT = "https://api.github.com"
TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 5 * 1024 * 1024

# GitHub owner and repository names are restricted to these characters, which
# is also what makes them safe to echo in reports.
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,99})"
_REPO_PATTERNS = (
    re.compile(rf"^(?:https?://)?(?:www\.)?github\.com/(?P<owner>{_NAME})/(?P<name>{_NAME})(?:[/?#].*)?$", re.I),
    re.compile(rf"^git@github\.com:(?P<owner>{_NAME})/(?P<name>{_NAME})$", re.I),
    re.compile(rf"^ssh://git@github\.com/(?P<owner>{_NAME})/(?P<name>{_NAME})$", re.I),
    re.compile(rf"^(?P<owner>{_NAME})/(?P<name>{_NAME})$"),
)


class GitHubError(Exception):
    """The GitHub API could not answer (network, rate limit, not found)."""

    def __init__(self, message: str, status: int | None = None, *, rate_limited: bool = False,
                 retry_at: float | None = None):
        super().__init__(message)
        self.status = status
        self.rate_limited = rate_limited
        self.retry_at = retry_at  # epoch seconds when a rate limit resets, if known

    @property
    def unreachable(self) -> bool:
        """The network or GitHub itself failed, rather than this request."""
        return self.status is None


@dataclass(frozen=True)
class RepoRef:
    owner: str
    name: str

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.full_name}"


def parse_repo(spec: str) -> RepoRef | None:
    """Parse ``owner/name`` or a GitHub URL. Returns None if not GitHub."""
    spec = spec.strip()
    for pattern in _REPO_PATTERNS:
        m = pattern.match(spec)
        if m:
            name = m.group("name")
            if name.lower().endswith(".git"):
                name = name[:-4]
            if not name:
                return None
            return RepoRef(m.group("owner"), name)
    return None


class Client(Protocol):
    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any: ...


class GitHubClient:
    def __init__(self, token: str | None = None, timeout: float = TIMEOUT_SECONDS):
        self._token = token if token is not None else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
        self._timeout = timeout

    def get_json(self, path: str, params: dict[str, str] | None = None) -> Any:
        url = API_ROOT + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        req.add_header("User-Agent", f"agent-preflight/{__version__}")
        if self._token:
            req.add_header("Authorization", f"Bearer {self._token}")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                body = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429) and exc.headers.get("x-ratelimit-remaining") == "0":
                raise GitHubError(
                    "GitHub API rate limit reached; set GITHUB_TOKEN to raise it",
                    exc.code,
                    rate_limited=True,
                    retry_at=_epoch(exc.headers.get("x-ratelimit-reset")),
                ) from None
            if exc.code == 404:
                raise GitHubError("not found or not accessible", 404) from None
            raise GitHubError(f"GitHub API returned HTTP {exc.code}", exc.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GitHubError(f"could not reach GitHub API ({type(exc).__name__})") from None
        if len(body) > MAX_RESPONSE_BYTES:
            raise GitHubError("GitHub API response too large")
        return json.loads(body)


def _epoch(value: str | None) -> float | None:
    try:
        return float(value) if value else None
    except ValueError:
        return None
