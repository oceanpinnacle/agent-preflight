"""The user's ignore list for false positives.

The list lives in the user's home directory and is never read from a scanned
repository or skill: a file shipped inside the code being checked would let an
attacker switch off the checks for their own payload.

Entries are deliberately narrow:

repo
    Trust a repository's (or a whole owner's) reputation signals, for example
    your own brand-new repository. Only ``RPxxx`` rules are affected; the
    code itself is still scanned.
url
    Trust an installer URL prefix (``https://`` only) for the download-and-run
    rules ``AP301``/``AP302``, for example an official install script.
skill
    Accept one rule in one file of an installed skill or plugin. The entry is
    pinned to the file's current SHA-256, so it stops applying as soon as the
    file changes. Findings that belong to no single file are pinned to the
    whole unit's content.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_preflight.github import parse_repo
from agent_preflight.models import Finding, Report

IGNORE_VERSION = 1
HOME_ENV = "AGENT_PREFLIGHT_HOME"
URL_RULES = frozenset({"AP301", "AP302"})

_RULE_ID = re.compile(r"^[A-Z]{2}\d{3}$")
_OWNER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
_URL_IN_COMMAND = re.compile(r"https?://[^\s'\"`|;&<>()]+", re.I)
# Hosts where the first path segments decide who controls the content.
_SHARED_HOSTS = frozenset(
    {"github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gist.github.com",
     "objects.githubusercontent.com", "gitlab.com", "bitbucket.org"}
)
_IGNORE_SUBCOMMAND = re.compile(r"\bignore\s+(repo|url|skill|remove)\b", re.I)
_TOOL_NAME = re.compile(r"agent[-_]preflight", re.I)
# The plugin's launcher, which can be run by a relative path without the tool's name.
_LAUNCHER_IGNORE = re.compile(r"\bcli\.py[\"']?\s+ignore\s+(repo|url|skill|remove)\b", re.I)


def default_ignore_path() -> Path:
    """``$AGENT_PREFLIGHT_HOME/ignore.json`` or ``~/.agent-preflight/ignore.json``.

    Unlike the pin store this does not follow ``CLAUDE_PLUGIN_DATA``: the
    command line and the hook must read the same file.
    """
    base = os.environ.get(HOME_ENV)
    return Path(base) / "ignore.json" if base else Path.home() / ".agent-preflight" / "ignore.json"


def unit_key(path: str | os.PathLike[str]) -> str:
    """Stable key for an installed unit (same as the pin store uses)."""
    return str(Path(path).resolve())


def unit_digest(hashes: Mapping[str, str]) -> str:
    """One hash over a unit's whole content, for findings tied to no single file."""
    digest = hashlib.sha256()
    for rel in sorted(hashes):
        digest.update(f"{rel}\0{hashes[rel]}\n".encode())
    return digest.hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _same_path(a: str, b: str) -> bool:
    return os.path.normcase(a) == os.path.normcase(b)


# --- validation ---------------------------------------------------------------


class IgnoreError(ValueError):
    """An entry that cannot be added (bad rule id, too broad a URL, ...)."""


def check_rule(rule: str, *, prefix: str | None = None) -> str:
    rule = rule.strip().upper()
    if not _RULE_ID.match(rule):
        raise IgnoreError(f"not a rule id: {rule!r} (expected something like AP301)")
    if prefix and not rule.startswith(prefix):
        raise IgnoreError(f"{rule} cannot be ignored here; only {prefix}xxx rules can")
    return rule


def normalize_repo(spec: str) -> str:
    """``owner/name`` (or ``owner/*``) in lower case."""
    spec = spec.strip()
    if spec.endswith("/*"):
        owner = spec[:-2].rsplit("/", 1)[-1]
        if not _OWNER.match(owner):
            raise IgnoreError(f"not a GitHub owner: {owner!r}")
        return f"{owner.lower()}/*"
    repo = parse_repo(spec)
    if repo is None:
        raise IgnoreError(f"not a GitHub repository: {spec!r}")
    return repo.full_name.lower()


def normalize_url_prefix(prefix: str) -> str:
    """Validate an installer URL prefix and return it in canonical form."""
    parts = urlsplit(prefix.strip())
    if parts.scheme.lower() != "https":
        raise IgnoreError("only https:// URLs can be trusted")
    host = (parts.hostname or "").lower()
    if not host or "." not in host or parts.username or parts.password:
        raise IgnoreError(f"not a usable URL: {prefix!r}")
    if parts.query or parts.fragment:
        raise IgnoreError("leave out the query string and fragment")
    path = parts.path or "/"
    segments = [s for s in path.split("/") if s]
    if host in _SHARED_HOSTS and len(segments) < 2:
        raise IgnoreError(f"{host} hosts many people's files; give at least the owner and repository in the path")
    port = f":{parts.port}" if parts.port else ""
    return f"https://{host}{port}{path}"


# --- the list -----------------------------------------------------------------


@dataclass
class IgnoreList:
    path: Path
    entries: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path | None = None) -> IgnoreList:
        path = path or default_ignore_path()
        ignore = cls(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return ignore
        if isinstance(data, dict) and data.get("version") == IGNORE_VERSION and isinstance(data.get("entries"), list):
            ignore.entries = [e for e in data["entries"] if isinstance(e, dict)]
        return ignore

    def save(self) -> None:
        from agent_preflight.pinning import write_atomic

        payload = json.dumps({"version": IGNORE_VERSION, "entries": self.entries}, indent=1)
        write_atomic(self.path, payload)

    def _of(self, kind: str) -> list[dict[str, Any]]:
        return [e for e in self.entries if e.get("kind") == kind]

    def _add(self, entry: dict[str, Any]) -> bool:
        """Add an entry unless an identical one exists. Returns True if added."""
        core = {k: v for k, v in entry.items() if k != "added_at"}
        for existing in self.entries:
            if {k: v for k, v in existing.items() if k != "added_at"} == core:
                return False
        self.entries.append({**entry, "added_at": _now()})
        return True

    # adding

    def add_repo(self, spec: str, rules: Iterable[str] = ()) -> bool:
        checked = sorted({check_rule(r, prefix="RP") for r in rules})
        return self._add({"kind": "repo", "repo": normalize_repo(spec), "rules": checked})

    def add_url(self, prefix: str) -> bool:
        return self._add({"kind": "url", "prefix": normalize_url_prefix(prefix)})

    def add_finding(self, unit: str, finding: Finding, hashes: Mapping[str, str]) -> bool:
        pinned_file = finding.file if finding.file in hashes else None
        sha = hashes[pinned_file] if pinned_file else unit_digest(hashes)
        return self._add(
            {"kind": "skill", "path": unit_key(unit), "rule": finding.rule_id, "file": pinned_file, "sha256": sha}
        )

    def remove(self, index: int) -> dict[str, Any]:
        """Remove the entry numbered ``index`` (1-based, as listed)."""
        if not 1 <= index <= len(self.entries):
            raise IgnoreError(f"no entry number {index}")
        return self.entries.pop(index - 1)

    # matching

    def repo_ignored(self, full_name: str, rule_id: str) -> bool:
        if not rule_id.startswith("RP"):
            return False
        name = full_name.lower()
        owner = name.split("/", 1)[0]
        for e in self._of("repo"):
            target = e.get("repo")
            if target in (name, f"{owner}/*") and (not e.get("rules") or rule_id in e["rules"]):
                return True
        return False

    def url_trusted(self, url: str) -> bool:
        try:
            canonical = normalize_url_prefix(url)
        except IgnoreError:
            return False
        return any(canonical.startswith(e.get("prefix", "\0")) for e in self._of("url"))

    def command_urls_trusted(self, command: str) -> bool:
        """True if the command fetches from at least one URL and all of them are trusted."""
        urls = _URL_IN_COMMAND.findall(command)
        return bool(urls) and all(self.url_trusted(u) for u in urls)

    def finding_ignored(self, unit: str, finding: Finding, hashes: Mapping[str, str]) -> bool:
        key = unit_key(unit)
        pinned_file = finding.file if finding.file in hashes else None
        sha = hashes[pinned_file] if pinned_file else unit_digest(hashes)
        for e in self._of("skill"):
            if (
                _same_path(e.get("path", ""), key)
                and e.get("rule") == finding.rule_id
                and e.get("file") == pinned_file
                and e.get("sha256") == sha
            ):
                return True
        return False

    def has_skill_entries(self, unit: str) -> bool:
        key = unit_key(unit)
        return any(_same_path(e.get("path", ""), key) for e in self._of("skill"))

    # applying to reports

    def apply_to_unit(self, report: Report, unit: str, hashes: Mapping[str, str]) -> None:
        _filter(report, lambda f: self.finding_ignored(unit, f, hashes))

    def apply_to_repo(self, report: Report, full_name: str) -> None:
        _filter(report, lambda f: self.repo_ignored(full_name, f.rule_id))

    def apply_to_command(self, report: Report, command: str) -> None:
        """Repository findings carry the repository name in ``file``."""
        urls_ok = self.command_urls_trusted(command)

        def ignored(f: Finding) -> bool:
            if f.rule_id in URL_RULES:
                return urls_ok
            return f.file is not None and self.repo_ignored(f.file, f.rule_id)

        _filter(report, ignored)

    def describe(self, entry: dict[str, Any]) -> str:
        kind = entry.get("kind")
        if kind == "repo":
            rules = ", ".join(entry.get("rules") or []) or "all RP rules"
            return f"repo  {entry.get('repo')}  ({rules})"
        if kind == "url":
            return f"url   {entry.get('prefix')}  (AP301, AP302)"
        if kind == "skill":
            where = entry.get("file") or "(whole unit)"
            return f"skill {entry.get('path')}  {entry.get('rule')} in {where}  sha256 {str(entry.get('sha256'))[:12]}"
        return f"unknown entry {kind!r}"


def _filter(report: Report, ignored) -> None:
    kept = [f for f in report.findings if not ignored(f)]
    report.suppressed += len(report.findings) - len(kept)
    report.findings = kept


def touches_ignore_list(command: str) -> bool:
    """Does a shell command add to or edit the ignore list?

    An agent can be talked into silencing a finding by the very content it is
    reading, so these commands always need the user's confirmation.
    """
    if _LAUNCHER_IGNORE.search(command):
        return True
    if _TOOL_NAME.search(command) is None:
        custom = os.environ.get(HOME_ENV)
        return bool(custom) and custom in command and "ignore.json" in command
    return bool(_IGNORE_SUBCOMMAND.search(command)) or "ignore.json" in command
