"""Cache of reputation results for the hook.

Repository reputation changes slowly, but an agent may clone or install from
the same repository many times in a session. Caching the *findings* (short,
fixed messages; never raw API responses, which carry attacker-written text)
keeps the hook fast and saves the 60 requests/hour of the anonymous GitHub API.

When GitHub says the rate limit is used up, or cannot be reached at all, the
hook stops calling it for a while instead of waiting on every command.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from agent_preflight.models import Finding, Maker
from agent_preflight.pinning import default_store_path, write_atomic

CACHE_VERSION = 2
TTL_SECONDS = 6 * 60 * 60
MAX_ENTRIES = 500
UNREACHABLE_BACKOFF_SECONDS = 2 * 60
RATE_LIMIT_BACKOFF_SECONDS = 15 * 60  # when GitHub does not say when the limit resets
MAX_BACKOFF_SECONDS = 60 * 60


def default_cache_path() -> Path:
    """Next to the pin store (the plugin's data directory when run as a hook)."""
    return default_store_path().parent / "reputation-cache.json"


class ReputationCache:
    def __init__(self, path: Path):
        self.path = path
        self.repos: dict[str, dict[str, Any]] = {}
        self.backoff_until = 0.0
        self.backoff_reason = ""
        self.dirty = False

    @classmethod
    def load(cls, path: Path | None = None) -> ReputationCache:
        cache = cls(path or default_cache_path())
        try:
            data = json.loads(cache.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return cache
        if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
            return cache
        if isinstance(data.get("repos"), dict):
            cache.repos = data["repos"]
        try:
            cache.backoff_until = float(data.get("backoff_until", 0))
        except (TypeError, ValueError):
            cache.backoff_until = 0.0
        cache.backoff_reason = str(data.get("backoff_reason", ""))[:200]
        return cache

    def save(self) -> None:
        if not self.dirty:
            return
        if len(self.repos) > MAX_ENTRIES:
            newest = sorted(self.repos.items(), key=lambda kv: kv[1].get("checked_at", 0), reverse=True)
            self.repos = dict(newest[:MAX_ENTRIES])
        payload = {
            "version": CACHE_VERSION,
            "repos": self.repos,
            "backoff_until": self.backoff_until,
            "backoff_reason": self.backoff_reason,
        }
        write_atomic(self.path, json.dumps(payload, indent=1))
        self.dirty = False

    # repositories

    def get(self, full_name: str, now: float | None = None) -> list[Finding] | None:
        """Cached findings for a repository, or None if missing or expired."""
        now = time.time() if now is None else now
        entry = self.repos.get(full_name.lower())
        if not isinstance(entry, dict):
            return None
        checked_at = entry.get("checked_at")
        if not isinstance(checked_at, (int, float)) or not 0 <= now - checked_at < TTL_SECONDS:
            return None
        raw = entry.get("findings")
        if not isinstance(raw, list):
            return None
        findings = [Finding.from_dict(d) for d in raw]
        if any(f is None for f in findings):
            return None
        return findings  # type: ignore[return-value]

    def maker(self, full_name: str) -> Maker | None:
        """Who is behind a repository that ``get`` still knows."""
        entry = self.repos.get(full_name.lower())
        return Maker.from_dict(entry.get("maker")) if isinstance(entry, dict) else None

    def put(
        self, full_name: str, findings: list[Finding], now: float | None = None, maker: Maker | None = None
    ) -> None:
        now = time.time() if now is None else now
        self.repos[full_name.lower()] = {
            "checked_at": now,
            "findings": [f.to_dict() for f in findings],
            "maker": asdict(maker) if maker else None,
        }
        self.dirty = True

    # backing off

    def paused(self, now: float | None = None) -> str | None:
        """Why GitHub should not be called right now, or None."""
        now = time.time() if now is None else now
        if now >= self.backoff_until:
            return None
        return self.backoff_reason or "paused"

    def pause(self, reason: str, *, until: float | None = None, seconds: float = 0, now: float | None = None) -> None:
        now = time.time() if now is None else now
        target = until if until is not None else now + seconds
        # Never trust a reset time far in the future (clock skew, bad header).
        self.backoff_until = min(max(target, now), now + MAX_BACKOFF_SECONDS)
        self.backoff_reason = reason
        self.dirty = True
