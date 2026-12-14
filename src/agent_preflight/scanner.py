"""Walk a local directory and apply the static rules to every file.

The scanner only reads files. It never executes, imports or builds anything
from the target, and it never follows symbolic links (a link could point at
the user's own secrets, or loop forever).
"""

from __future__ import annotations

import os
from pathlib import Path

from agent_preflight import rules
from agent_preflight.models import Finding, Report, Severity

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 5000
SKIP_DIRS = frozenset({".git"})

# Magic numbers of native executables: Windows PE, ELF, Mach-O (32/64, fat).
_EXECUTABLE_MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)


def _is_link(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)  # Windows junctions, Python 3.12+
    return path.is_symlink() or bool(is_junction and is_junction())


def _link_escapes(link: Path, root: Path) -> bool:
    try:
        target = (link.parent / os.readlink(link)).resolve(strict=False)
    except OSError:
        return True
    return not target.is_relative_to(root)


def scan_file(path: Path, rel: str) -> list[Finding]:
    """Apply the static rules to one file. ``rel`` is the name used in findings."""
    try:
        with path.open("rb") as fh:
            data = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return [Finding("AP904", Severity.INFO, "File could not be read", rel)]

    findings: list[Finding] = []
    if b"\x00" in data[:8192]:  # binary: only native executables are reported
        if data.startswith(_EXECUTABLE_MAGIC):
            findings.append(
                Finding("AP901", Severity.MEDIUM, "Bundled native executable (cannot be reviewed as text)", rel)
            )
        return findings

    if len(data) > MAX_FILE_BYTES:
        data = data[:MAX_FILE_BYTES]
        findings.append(
            Finding("AP903", Severity.INFO, "File larger than scan limit; only the start was scanned", rel)
        )

    text = data.decode("utf-8", errors="replace")
    findings.extend(rules.scan_text(text, rel))
    return findings


def walk_files(root: Path) -> tuple[list[tuple[Path, str]], list[Finding]]:
    """List the regular files under ``root`` without following links.

    Returns ``(files, findings)`` where files are ``(path, relative posix name)``
    pairs and findings are walk-level signals (escaping links, file cap).
    """
    files: list[tuple[Path, str]] = []
    findings: list[Finding] = []
    root_resolved = root.resolve()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept_dirs = []
        for name in sorted(dirnames):
            sub = current / name
            if name in SKIP_DIRS:
                continue
            if _is_link(sub):
                if _link_escapes(sub, root_resolved):
                    rel = sub.relative_to(root).as_posix()
                    findings.append(
                        Finding("AP902", Severity.HIGH, "Symbolic link points outside the scanned directory", rel)
                    )
                continue
            kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            path = current / name
            rel = path.relative_to(root).as_posix()
            if _is_link(path):
                if _link_escapes(path, root_resolved):
                    findings.append(
                        Finding("AP902", Severity.HIGH, "Symbolic link points outside the scanned directory", rel)
                    )
                continue
            if len(files) >= MAX_FILES:
                findings.append(
                    Finding("AP905", Severity.INFO, f"Stopped after {MAX_FILES} files; the rest was not scanned")
                )
                return files, findings
            files.append((path, rel))
    return files, findings


def scan_path(target: str | os.PathLike[str]) -> Report:
    """Scan a directory (or a single file) and return a report."""
    root = Path(target)
    if not root.exists():
        raise FileNotFoundError(str(root))

    report = Report(target=str(root))
    if root.is_file():
        report.extend(scan_file(root, root.name))
    else:
        files, walk_findings = walk_files(root)
        report.extend(walk_findings)
        for path, rel in files:
            report.extend(scan_file(path, rel))
    report.extend(rules.correlate(report.findings))
    return report
