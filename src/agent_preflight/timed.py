"""Scan a directory within a time limit and say honestly what was not scanned.

Claude Code kills a hook that takes too long, and a killed hook says nothing:
a huge repository, or a file crafted to be slow, would pass without a word. So
the hook scans in a separate process, riskiest files first, and stops that
process itself while there is still time to report.

The worker prints one JSON object per line: the file count, then one line per
scanned file, then ``{"done": true}``. Lines written before it was stopped
still count.
"""

from __future__ import annotations

import faulthandler
import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_preflight import rules
from agent_preflight.models import Finding, Report, Severity
from agent_preflight.scanner import FULL_FILE_BYTES, priority, scan_file, walk_files

# ``python -I`` ignores the environment and the current directory, so nothing
# in the scanned repository can be imported by the worker.
_START_WORKER = (
    "import sys; sys.path.insert(0, sys.argv[1]); from agent_preflight.timed import worker; "
    "worker(sys.argv[2], float(sys.argv[3]))"
)


@dataclass
class TimedScan:
    report: Report
    complete: bool
    scanned: int
    total: int | None  # None: the files could not even be listed in time


def worker(target: str, seconds: float) -> None:
    # If the hook itself is killed, do not keep running without it. This works
    # even in the middle of a slow pattern, unlike a Python timer.
    faulthandler.dump_traceback_later(seconds + 5, exit=True)

    def say(line: dict[str, Any]) -> None:
        sys.stdout.write(json.dumps(line) + "\n")
        sys.stdout.flush()

    files, walk_findings = walk_files(Path(target), max_files=None)
    say({"total": len(files), "findings": [f.to_dict() for f in walk_findings]})
    for path, rel in sorted(files, key=lambda item: priority(item[1])):
        say({"findings": [f.to_dict() for f in scan_file(path, rel, FULL_FILE_BYTES)]})
    say({"done": True})


def timed_scan(target: str, seconds: float) -> TimedScan:
    """Scan ``target`` for at most ``seconds``."""
    with tempfile.TemporaryFile() as out:
        seconds = max(seconds, 0.1)
        package_root = str(Path(__file__).resolve().parents[1])
        command = [sys.executable, "-I", "-c", _START_WORKER, package_root, target, str(seconds)]
        try:
            subprocess.run(
                command, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.DEVNULL, timeout=seconds
            )
        except (subprocess.TimeoutExpired, OSError):
            pass  # reported as incomplete below
        out.seek(0)
        lines = out.read().split(b"\n")

    result = TimedScan(Report(target=target), complete=False, scanned=0, total=None)
    for raw in lines[:-1]:  # the last piece is empty, or cut off in the middle
        line = json.loads(raw)
        if line.get("done"):
            result.complete = True
            continue
        if "total" in line:
            result.total = line["total"]
        else:
            result.scanned += 1
        result.report.extend([f for f in map(Finding.from_dict, line["findings"]) if f is not None])
    result.report.extend(rules.correlate(result.report.findings))
    if not result.complete:
        result.report.add(Finding("AP907", Severity.MEDIUM, "The scan did not finish; the rest was not scanned"))
    return result
