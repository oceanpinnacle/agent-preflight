import json
from datetime import datetime, timedelta, timezone

from agent_preflight import hook
from agent_preflight.cache import MAX_BACKOFF_SECONDS, MAX_ENTRIES, TTL_SECONDS, ReputationCache, default_cache_path
from agent_preflight.github import GitHubError
from agent_preflight.models import Finding, Severity

NOW = datetime.now(timezone.utc)
T0 = 1_000_000.0


def iso(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class CountingClient:
    """A repository created yesterday; counts API calls; can be told to fail."""

    def __init__(self, error=None):
        self.calls = 0
        self.error = error

    def get_json(self, path, params=None):
        self.calls += 1
        if self.error:
            raise self.error
        if path.startswith("/repos/"):
            return {"full_name": path[len("/repos/"):], "created_at": iso(1), "stargazers_count": 3,
                    "license": {"spdx_id": "MIT"}}
        if path.startswith("/users/"):
            return {"created_at": iso(3000)}
        return {"total_count": 0}


def clone(name="me/new-tool"):
    return json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": f"git clone https://github.com/{name}"}})


def reason(out):
    return out["hookSpecificOutput"]["permissionDecisionReason"]


# --- the cache itself -----------------------------------------------------------


def test_round_trip_and_expiry(tmp_path):
    cache = ReputationCache(tmp_path / "c.json")
    finding = Finding("RP101", Severity.MEDIUM, "Repository was created 1 day(s) ago", "Me/Tool")
    cache.put("Me/Tool", [finding], now=T0)
    cache.save()

    loaded = ReputationCache.load(tmp_path / "c.json")
    assert loaded.get("me/tool", now=T0 + 60) == [finding]
    assert loaded.get("me/tool", now=T0 + TTL_SECONDS) is None
    assert loaded.get("me/tool", now=T0 - 60) is None  # clock went backwards
    assert loaded.get("other/repo", now=T0) is None


def test_clean_result_is_cached_too(tmp_path):
    cache = ReputationCache(tmp_path / "c.json")
    cache.put("a/b", [], now=T0)
    assert cache.get("a/b", now=T0 + 1) == []


def test_malformed_files_and_entries_are_ignored(tmp_path):
    path = tmp_path / "c.json"
    path.write_text("not json", encoding="utf-8")
    assert ReputationCache.load(path).repos == {}
    path.write_text(json.dumps({"version": 1, "repos": {"a/b": {"checked_at": T0, "findings": [{"x": 1}]}}}))
    assert ReputationCache.load(path).get("a/b", now=T0) is None


def test_keeps_only_the_newest_entries(tmp_path):
    cache = ReputationCache(tmp_path / "c.json")
    for i in range(MAX_ENTRIES + 5):
        cache.put(f"o/r{i}", [], now=T0 + i)
    cache.save()
    loaded = ReputationCache.load(tmp_path / "c.json")
    assert len(loaded.repos) == MAX_ENTRIES
    assert loaded.get("o/r0", now=T0 + 600) is None
    assert loaded.get(f"o/r{MAX_ENTRIES + 4}", now=T0 + 600) == []


def test_pause_is_bounded(tmp_path):
    cache = ReputationCache(tmp_path / "c.json")
    cache.pause("rate limit", until=T0 + 10 * MAX_BACKOFF_SECONDS, now=T0)
    assert cache.paused(now=T0 + MAX_BACKOFF_SECONDS - 1) == "rate limit"
    assert cache.paused(now=T0 + MAX_BACKOFF_SECONDS) is None


def test_lives_next_to_the_pin_store(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_PREFLIGHT_HOME", str(tmp_path))
    assert default_cache_path() == tmp_path / "reputation-cache.json"


# --- in the hook --------------------------------------------------------------


def test_second_clone_uses_the_cache():
    client = CountingClient()
    first = hook.handle(clone(), client=client)
    calls = client.calls
    second = hook.handle(clone("ME/New-Tool"), client=client)
    assert client.calls == calls  # no new API calls
    assert "RP101" in reason(first) and "RP101" in reason(second)
    assert "ME/New-Tool" in reason(second)  # reported under the name used in the command


def test_offline_mode_still_uses_cached_results(monkeypatch):
    hook.handle(clone(), client=CountingClient())
    monkeypatch.setenv("AGENT_PREFLIGHT_OFFLINE", "1")
    out = hook.handle(clone())
    assert "RP101" in reason(out) and "HK002" not in reason(out)


def test_rate_limit_pauses_github_calls():
    limited = CountingClient(GitHubError("GitHub API rate limit reached", 403, rate_limited=True))
    hook.handle(clone("a/one"), client=limited)
    assert limited.calls == 1

    healthy = CountingClient()
    out = hook.handle(clone("a/two"), client=healthy)
    assert healthy.calls == 0
    assert "hookSpecificOutput" not in out  # the command goes through the normal permission flow


def test_unreachable_github_pauses_briefly():
    down = CountingClient(GitHubError("could not reach GitHub API (URLError)"))
    hook.handle(clone("a/one"), client=down)
    healthy = CountingClient()
    hook.handle(clone("a/two"), client=healthy)
    assert healthy.calls == 0


def test_not_found_does_not_pause():
    missing = CountingClient(GitHubError("not found or not accessible", 404))
    hook.handle(clone("a/one"), client=missing)
    healthy = CountingClient()
    hook.handle(clone("a/two"), client=healthy)
    assert healthy.calls > 0
