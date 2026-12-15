"""Audit installed skills and plugins, and pin them by content hash.

Every installed skill or plugin ("unit") is hashed file by file. The first
time a unit is seen it is scanned in full; later, only files whose hash
changed are rescanned, so an update that slips in a payload ("rug pull") is
caught without rescanning everything on every session start.

Slash-command installs such as ``/plugin install`` cannot be intercepted by
hooks, so this audit is what covers them.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from agent_preflight import rules
from agent_preflight.models import Finding, Report, Severity
from agent_preflight.scanner import scan_file, walk_files

STORE_VERSION = 1
MAX_DISCOVERY_DEPTH = 6
HOME_ENV = "AGENT_PREFLIGHT_HOME"
ROOTS_ENV = "AGENT_PREFLIGHT_ROOTS"

# Directories that hold no installed code of their own: marketplace catalogs
# (installed plugins are copied into the cache), plugin data, trash, staging.
_DISCOVERY_SKIP = frozenset(
    {".git", "node_modules", "marketplaces", "data", ".trash", ".remote-plugin-install-staging"}
)
_PLUGIN_MANIFESTS = (".claude-plugin/plugin.json", ".codex-plugin/plugin.json")

NEW = "new"
CHANGED = "changed"
UNCHANGED = "unchanged"
RECHECKED = "rechecked"  # same files, but a newer version of this tool finds more


@dataclass
class UnitResult:
    path: str
    status: str  # NEW, CHANGED, UNCHANGED or RECHECKED
    changed_files: list[str] = field(default_factory=list)
    report: Report = field(default_factory=lambda: Report(target=""))


# --- discovery ----------------------------------------------------------------


def default_roots(project_dir: str | None = None) -> list[Path]:
    """Directories where agents load skills and plugins from."""
    override = os.environ.get(ROOTS_ENV)
    if override:
        return [Path(p) for p in override.split(os.pathsep) if p]
    home = Path.home()
    roots = [
        home / ".claude" / "skills",
        home / ".claude" / "plugins",
        home / ".codex" / "skills",
        home / ".codex" / "plugins",
        home / ".agents" / "skills",
    ]
    if project_dir:
        project = Path(project_dir)
        roots += [project / ".claude" / "skills", project / ".agents" / "skills"]
    return roots


def _is_unit(directory: Path) -> bool:
    if (directory / "SKILL.md").is_file():
        return True
    return any((directory / manifest).is_file() for manifest in _PLUGIN_MANIFESTS)


def discover_units(roots: Iterable[Path]) -> list[Path]:
    """Find skill and plugin directories under the given roots.

    A directory with a plugin manifest or a SKILL.md is one unit; its
    contents (including nested skills) belong to it, so discovery stops there.
    """
    units: list[Path] = []
    seen: set[Path] = set()

    def visit(directory: Path, depth: int) -> None:
        if depth > MAX_DISCOVERY_DEPTH or directory.is_symlink():
            return
        if _is_unit(directory):
            resolved = directory.resolve()
            if resolved not in seen:
                seen.add(resolved)
                units.append(directory)
            return
        try:
            children = sorted(p for p in directory.iterdir() if p.is_dir())
        except OSError:
            return
        for child in children:
            if child.name not in _DISCOVERY_SKIP:
                visit(child, depth + 1)

    for root in roots:
        if root.is_dir():
            visit(root, 0)
    return units


# --- pin store ----------------------------------------------------------------


def default_store_path() -> Path:
    base = os.environ.get(HOME_ENV) or os.environ.get("CLAUDE_PLUGIN_DATA")
    return Path(base) / "pins.json" if base else Path.home() / ".agent-preflight" / "pins.json"


class PinStore:
    def __init__(self, path: Path):
        self.path = path
        self.units: dict[str, dict[str, Any]] = {}
        # Units too slow for the session-start audit; only a full audit tries them.
        self.too_slow: set[str] = set()
        self.existed = False

    @classmethod
    def load(cls, path: Path) -> PinStore:
        store = cls(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return store
        if isinstance(data, dict) and data.get("version") == STORE_VERSION and isinstance(data.get("units"), dict):
            store.units = data["units"]
            too_slow = data.get("too_slow")
            store.too_slow = {k for k in too_slow if isinstance(k, str)} if isinstance(too_slow, list) else set()
            store.existed = True
        return store

    def save(self) -> None:
        data: dict[str, Any] = {"version": STORE_VERSION, "units": self.units}
        if self.too_slow:
            data["too_slow"] = sorted(self.too_slow)
        write_atomic(self.path, json.dumps(data, indent=1, sort_keys=True))


def write_atomic(path: Path, text: str) -> None:
    """Write a file so that a crash never leaves it half-written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.stem}-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# --- audit --------------------------------------------------------------------


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return "unreadable"
    return digest.hexdigest()


def audit_unit(unit: Path, store: PinStore) -> UnitResult:
    key = str(unit.resolve())
    files, walk_findings = walk_files(unit)
    hashes = {rel: hash_file(path) for path, rel in files}

    pin = store.units.get(key)
    if pin is None:
        status = NEW
        to_scan = set(hashes)
        kept: list[Finding] = []
    else:
        old_hashes: dict[str, str] = pin.get("files", {})
        to_scan = {rel for rel, h in hashes.items() if old_hashes.get(rel) != h}
        removed = set(old_hashes) - set(hashes)
        status = CHANGED if to_scan or removed else UNCHANGED
        known = [f for f in (Finding.from_dict(d) for d in pin.get("findings", [])) if f is not None]
        if pin.get("rules", 1) == rules.RULES_VERSION:
            kept = [f for f in known if f.file in hashes and f.file not in to_scan]
        else:
            kept = []

    changed = sorted(to_scan) if status == CHANGED else []
    if pin is not None and pin.get("rules", 1) != rules.RULES_VERSION:
        to_scan = set(hashes)
    fresh = [f for path, rel in files if rel in to_scan for f in scan_file(path, rel)]
    file_findings = kept + fresh
    if status == UNCHANGED:
        before = {(f.rule_id, f.file) for f in known}
        if any(f.severity >= Severity.MEDIUM and (f.rule_id, f.file) not in before for f in fresh):
            status = RECHECKED

    report = Report(target=str(unit))
    report.extend(walk_findings)
    report.extend(file_findings)
    report.extend(rules.correlate(report.findings))

    store.units[key] = {
        "files": hashes,
        "rules": rules.RULES_VERSION,
        "findings": [f.to_dict() for f in file_findings],
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    store.too_slow.discard(key)
    return UnitResult(str(unit), status, changed, report)


def _self_root() -> Path | None:
    """This tool's own install directory; its rule files would flag themselves."""
    plugin_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if plugin_root:
        return Path(plugin_root).resolve()
    here = Path(__file__).resolve()
    # src/agent_preflight/pinning.py -> repository or plugin root
    return here.parents[2] if len(here.parents) > 2 else None


def installed_units(roots: Iterable[Path]) -> list[Path]:
    """Every unit under ``roots`` except this tool itself."""
    self_root = _self_root()
    units = discover_units([r.resolve() for r in roots])
    return [u for u in units if self_root is None or u.resolve() != self_root]


def forget_removed(store: PinStore, roots: Iterable[Path], units: Iterable[Path]) -> None:
    """Drop stored units under ``roots`` that are not installed any more."""
    present = {str(u.resolve()) for u in units}
    root_list = [r.resolve() for r in roots]

    def gone(key: str) -> bool:
        return key not in present and any(Path(key).is_relative_to(r) for r in root_list)

    store.units = {key: pin for key, pin in store.units.items() if not gone(key)}
    store.too_slow = {key for key in store.too_slow if not gone(key)}


def audit(roots: Iterable[Path], store: PinStore) -> list[UnitResult]:
    """Audit every unit under ``roots`` and update ``store`` (not saved)."""
    roots = list(roots)
    units = installed_units(roots)
    results = [audit_unit(unit, store) for unit in units]
    forget_removed(store, roots, units)
    return results
