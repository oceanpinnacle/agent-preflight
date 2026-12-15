"""Check files that cannot be read as text.

A scanner that skips such files in silence gives attackers a place to hide.
Archives and office documents are opened in memory and their contents checked;
compiled code and anything else that stays unreadable is reported as such.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
import tarfile
import zipfile
import zlib
from typing import BinaryIO, Callable, Iterator

from agent_preflight.models import Finding, Severity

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
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
# Compressed files that the standard library can read.
_COMPRESSED = {b"\x1f\x8b": gzip.open, b"BZh": bz2.open, b"\xfd7zXZ\x00": lzma.open}
_CLOSED_ARCHIVES = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd")
READ_WHOLE = (*ZIP_MAGIC, *_COMPRESSED)

# Enough for real documents and bundles; larger ones count as not checked.
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
_MAX_MEMBERS = 2000
MAX_MEMBER_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_MAX_FINDINGS = 20
_DOCUMENT = re.compile(r"\.(docx|xlsx|pptx|dotx|xltx|potx|odt|ods|odp|epub)$", re.I)
_TAG = re.compile(rb"<[^<>]{0,2000}>")
_PARAGRAPH_END = re.compile(rb"</(w:p|a:p|text:p|p|div|li|h\d)>")

# Scans one file that is already in memory: (data, name) -> findings.
Scan = Callable[[bytes, str], "list[Finding]"]


class TooMuchData(Exception):
    """An archive unpacks to more than the limit."""


class Limited(io.RawIOBase):
    """Stops a small archive from unpacking to an enormous size."""

    def __init__(self, stream: BinaryIO, limit: int):
        self._stream, self._left = stream, limit

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[no-untyped-def]
        data = self._stream.read(len(buffer))
        self._left -= len(data)
        if self._left < 0:
            raise TooMuchData
        buffer[: len(data)] = data
        return len(data)


def is_binary(head: bytes) -> bool:
    return b"\x00" in head[:8192] or head.startswith((*READ_WHOLE, *_CLOSED_ARCHIVES))


def check_binary(data: bytes, rel: str, scan: Scan, *, nested: bool = False, shipped: bool = False) -> list[Finding]:
    """Findings for a file that is not text.

    ``shipped`` means the file came with the download, so a Python cache in it
    was not left there by running the code on this computer.
    """
    if data.startswith(_EXECUTABLE_MAGIC):
        return [Finding("AP901", Severity.MEDIUM, "Bundled native executable (cannot be reviewed as text)", rel)]
    if rel.lower().endswith((".pyc", ".pyo")):
        return [_python_bytecode(data, rel, shipped)]
    if data.startswith(b"\x00asm"):
        # Common in web packages, and it cannot reach the system by itself.
        return [Finding("AP908", Severity.LOW, "Compiled WebAssembly (cannot be reviewed as text)", rel)]
    if data.startswith(READ_WHOLE):
        if nested:
            return [Finding("AP909", Severity.MEDIUM, "Archive inside an archive; its contents were not checked", rel)]
        return _archive(data, rel, scan)
    if data.startswith(_CLOSED_ARCHIVES):
        return [Finding("AP909", Severity.MEDIUM, "Archive whose contents cannot be checked", rel)]
    if data[257:262] == b"ustar":
        return _archive(data, rel, scan)
    return []


def _python_bytecode(data: bytes, rel: str, shipped: bool) -> Finding:
    # "Unchecked" cache files run even when the visible source says something else.
    if int.from_bytes(data[4:8], "little") & 0b11 == 0b01:
        message = "Compiled Python that runs instead of the source next to it, even if they differ"
        return Finding("AP908", Severity.HIGH, message, rel)
    local_cache = not shipped and "__pycache__/" in rel
    severity = Severity.INFO if local_cache else Severity.MEDIUM
    return Finding("AP908", severity, "Compiled Python (cannot be reviewed as text)", rel)


class _Encrypted(Exception):
    pass


def _zip_members(data: bytes) -> Iterator[tuple[str, BinaryIO]]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = [m for m in archive.infolist() if not m.is_dir()]
        if any(m.flag_bits & 1 for m in members):
            raise _Encrypted
        for member in members:
            with archive.open(member) as fh:
                yield member.filename, fh


def _tar_members(data: bytes) -> Iterator[tuple[str, BinaryIO]]:
    """Files of a tar archive, compressed or not, or one compressed file."""
    opener = next((o for magic, o in _COMPRESSED.items() if data.startswith(magic)), None)

    def stream() -> io.BufferedReader:
        raw = io.BytesIO(data)
        return io.BufferedReader(Limited(opener(raw) if opener else raw, _MAX_TOTAL_BYTES))

    if stream().read(262)[257:] != b"ustar":
        yield "content", stream()
        return
    with tarfile.open(fileobj=stream(), mode="r|") as archive:
        for member in archive:
            fh = archive.extractfile(member) if member.isfile() else None
            if fh is not None:
                yield member.name, fh


def _archive(data: bytes, rel: str, scan: Scan) -> list[Finding]:
    unread = Finding("AP909", Severity.MEDIUM, "Archive whose contents could not be fully checked", rel)
    if len(data) > MAX_ARCHIVE_BYTES:
        return [unread]
    is_document = _DOCUMENT.search(rel) is not None
    members = _zip_members(data) if data.startswith(ZIP_MAGIC) else _tar_members(data)
    findings: list[Finding] = []
    count = total = 0
    try:
        for member, fh in members:
            count += 1
            content = fh.read(8192)
            if not is_binary(content):  # images, sound and programs are recognized by their start
                content += fh.read(MAX_MEMBER_BYTES + 1 - len(content))
            total += len(content)
            if count > _MAX_MEMBERS or total > _MAX_TOTAL_BYTES or len(content) > MAX_MEMBER_BYTES:
                return [*findings, unread]
            name = f"{rel}/{member}"
            if is_document and name.lower().endswith((".xml", ".html", ".xhtml")):
                # Paragraphs stay apart; formatting inside a sentence does not split it.
                content = _TAG.sub(b"", _PARAGRAPH_END.sub(b"\n", content))
                name += ".txt"
            if len(findings) < _MAX_FINDINGS:
                findings.extend(scan(content, name))
    except _Encrypted:
        return [Finding("AP909", Severity.HIGH, "Password-protected archive: no check can see its contents", rel)]
    except (
        TooMuchData, zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError,
        EOFError, OSError, ValueError, RuntimeError, NotImplementedError,
    ):
        return [*findings, unread]
    if not is_document:
        findings.append(Finding("AP909", Severity.INFO, f"Archive; the {count} files in it were checked", rel))
    return findings
