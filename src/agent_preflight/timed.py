"""Scan or audit within a time limit and say honestly what was not checked.

Claude Code kills a hook that takes too long, and a killed hook says nothing:
a huge repository, or a file crafted to be slow, would pass without a word. So
the hook does the work in a separate process and stops that process itself
while there is still time to report.

A worker prints one JSON object per line as it goes and ``{"done": true}`` at
the end. Lines written before it was stopped still count.
"""

from __future__ import annotations

import faulthandler
import json
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_preflight import rules
from agent_preflight.models import Finding, Report, Severity
from agent_preflight.pinning import PinStore, UnitResult, audit_unit, forget_removed, installed_units
from agent_preflight.scanner import FULL_FILE_BYTES, priority, scan_file, walk_files

# ``python -I`` ignores the environment and the current directory, so nothing
# in the scanned folders can be imported by the worker.
_START_WORKER = (
    "import sys; sys.path.insert(0, sys.argv[1]); from agent_preflight import timed; "
    "timed.run_worker(sys.argv[2], float(sys.argv[3]), sys.argv[4:])"
)


def say(line: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(line) + "\n")
    sys.stdout.flush()


def run_worker(name: str, seconds: float, args: list[str]) -> None:
    # If the hook itself is killed, do not keep running without it. This works
    # even in the middle of a slow pattern, unlike a Python timer.
    faulthandler.dump_traceback_later(seconds + 5, exit=True)
    if name == "peek":
        from agent_preflight.peek import worker  # imports this module
    else:
        worker = {"scan": _scan_worker, "audit": _audit_worker}[name]
    worker(args)
    say({"done": True})


def run_limited(name: str, args: list[str], seconds: float) -> tuple[list[dict[str, Any]], bool]:
    """Run a worker for at most ``seconds``. Returns its lines and whether it finished."""
    seconds = max(seconds, 0.1)
    package_root = str(Path(__file__).resolve().parents[1])
    command = [sys.executable, "-I", "-c", _START_WORKER, package_root, name, str(seconds), *args]
    with tempfile.TemporaryFile() as out:
        try:
            subprocess.run(
                command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL, timeout=seconds
            )
        except (subprocess.TimeoutExpired, OSError):
            pass  # the caller reports what is missing
        out.seek(0)
        # The last piece is empty, or a line that was cut off in the middle.
        lines = [json.loads(raw) for raw in out.read().split(b"\n")[:-1]]
    finished = bool(lines) and lines[-1].get("done") is True
    return (lines[:-1] if finished else lines), finished


def _findings(items: list[Any]) -> list[Finding]:
    return [f for f in map(Finding.from_dict, items) if f is not None]


# --- one directory --------------------------------------------------------------


@dataclass
class TimedScan:
    report: Report
    complete: bool
    scanned: int
    total: int | None  # None: the files could not even be listed in time


def _scan_worker(args: list[str]) -> None:
    own = args[1] if len(args) > 1 else None
    files, walk_findings = walk_files(Path(args[0]), max_files=None)
    say({"total": len(files), "findings": [f.to_dict() for f in walk_findings]})
    for path, rel in sorted(files, key=lambda item: priority(item[1])):
        say({"findings": [f.to_dict() for f in scan_file(path, rel, FULL_FILE_BYTES, shipped=True, own=own)]})


def timed_scan(target: str, seconds: float, own: str | None = None) -> TimedScan:
    """Scan ``target`` for at most ``seconds``, riskiest files first.

    ``own`` is the "owner/name" it was cloned from, if known.
    """
    lines, complete = run_limited("scan", [target, own] if own else [target], seconds)
    report = Report(target=target)
    for line in lines:
        report.extend(_findings(line["findings"]))
    report.extend(rules.correlate(report.findings))
    if not complete:
        report.add(Finding("AP907", Severity.MEDIUM, "The scan did not finish; the rest was not scanned"))
    return TimedScan(report, complete, scanned=max(len(lines) - 1, 0), total=lines[0]["total"] if lines else None)


# --- installed skills and plugins -------------------------------------------------


@dataclass
class TimedAudit:
    results: list[UnitResult] = field(default_factory=list)
    waiting: list[str] = field(default_factory=list)  # not reached; the next audit continues here
    too_slow: list[str] = field(default_factory=list)  # needs an audit without a time limit
    listed: bool = True  # False: the installed units could not even be listed


def _audit_worker(args: list[str]) -> None:
    began = time.monotonic()
    store = PinStore.load(Path(args[0]))
    units = installed_units(Path(root) for root in args[1:])
    say({"units": [str(u) for u in units]})
    for unit in units:
        key = str(unit.resolve())
        if key in store.too_slow:
            continue
        say({"start": str(unit), "at": time.monotonic() - began})
        try:
            result = audit_unit(unit, store)
        except Exception:  # one broken unit must not hide the rest; it stays listed as unchecked
            continue
        say(
            {
                "unit": result.path,
                "status": result.status,
                "changed_files": result.changed_files,
                "findings": [f.to_dict() for f in result.report.findings],
                "key": key,
                "pin": store.units[key],
            }
        )


def timed_audit(roots: list[Path], store: PinStore, seconds: float) -> TimedAudit:
    """``pinning.audit`` for at most ``seconds``. Updates ``store`` (not saved).

    Finished units are pinned, so the next audit only hashes them and gets
    further. A unit that used up most of the time alone would stop every later
    audit too: it is set aside and reported until a full audit has checked it.
    """
    lines, complete = run_limited("audit", [str(store.path), *map(str, roots)], seconds)
    if not lines:
        return TimedAudit(listed=False)

    outcome = TimedAudit()
    units = lines[0]["units"]
    started: dict[str, Any] = {}
    for line in lines[1:]:
        if "start" in line:
            started = line
            continue
        report = Report(target=line["unit"], findings=_findings(line["findings"]))
        outcome.results.append(UnitResult(line["unit"], line["status"], line["changed_files"], report))
        store.units[line["key"]] = line["pin"]
        started = {}
    if started and not complete and seconds - started["at"] > seconds / 2:
        store.too_slow.add(str(Path(started["start"]).resolve()))

    forget_removed(store, roots, map(Path, units))
    finished = {r.path for r in outcome.results}
    for unit in units:
        if unit not in finished:
            slow = str(Path(unit).resolve()) in store.too_slow
            (outcome.too_slow if slow else outcome.waiting).append(unit)
    return outcome
