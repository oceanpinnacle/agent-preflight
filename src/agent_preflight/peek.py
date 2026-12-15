"""Read a repository before it is installed, without writing it to disk.

GitHub's archive of the repository is downloaded into memory and scanned
there. Nothing is extracted, run or imported.

An archive alone cannot be trusted: with ``export-ignore`` in
``.gitattributes`` a repository can leave files out of its archives that
``git clone`` does deliver. So the archive is compared with the file list from
the GitHub API, and files that are missing or different are read one by one.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import BinaryIO

from agent_preflight import __version__, rules
from agent_preflight.autorun import MAX_CONFIG_BYTES, find_autoruns
from agent_preflight.commands import InstallTarget
from agent_preflight.github import GitHubClient, GitHubError
from agent_preflight.models import AutoRun, Finding, Report
from agent_preflight.opaque import Limited, TooMuchData
from agent_preflight.scanner import FULL_FILE_BYTES, priority, scan_bytes
from agent_preflight.timed import run_limited, say

ARCHIVE_HOST = "codeload.github.com"
RAW_HOST = "raw.githubusercontent.com"
TIMEOUT_SECONDS = 8  # without any data
DOWNLOAD_SECONDS = 12  # for one whole download
MAX_ARCHIVE_BYTES = 60 * 1024 * 1024
MAX_UNPACKED_BYTES = 250 * 1024 * 1024
# Read one by one: files an archive left out, or the riskiest of a huge repository.
MAX_SINGLE_FILES = 600
MAX_SINGLE_BYTES = 16 * 1024 * 1024
MAX_SINGLE_TOTAL = 100 * 1024 * 1024
SINGLE_SECONDS = 8  # no new downloads after this; what is missing is reported


class _Unavailable(Exception):
    """The repository could not be read; the message is safe to show."""


# --- downloading ------------------------------------------------------------------


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        url = urllib.parse.urlsplit(newurl)
        if url.scheme != "https" or url.hostname not in (ARCHIVE_HOST, RAW_HOST):
            return None  # reported as an HTTP error
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_in_time(response: BinaryIO, limit: int) -> bytes:
    """Up to ``limit`` bytes. A connection that only trickles is given up."""
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    parts: list[bytes] = []
    size = 0
    while size < limit:
        part = response.read1(min(limit - size, 1024 * 1024))  # type: ignore[attr-defined]
        if not part:
            break
        parts.append(part)
        size += len(part)
        if time.monotonic() > deadline:
            raise TimeoutError
    return b"".join(parts)


def _download(host: str, path: str, limit: int) -> bytes | None:
    """The body of an https URL, or None if it is longer than ``limit``."""
    request = urllib.request.Request(f"https://{host}/{path}", headers={"User-Agent": f"agent-preflight/{__version__}"})
    try:
        with urllib.request.build_opener(_SameHost).open(request, timeout=TIMEOUT_SECONDS) as response:
            body = _read_in_time(response, limit + 1)
    except urllib.error.HTTPError as exc:
        raise _Unavailable("not found or not public" if exc.code == 404 else f"GitHub returned HTTP {exc.code}") from None
    except OSError as exc:
        raise _Unavailable(f"could not reach GitHub ({type(exc).__name__})") from None
    return body if len(body) <= limit else None


def unpack(archive: bytes, limit: int = MAX_UNPACKED_BYTES) -> dict[str, bytes]:
    """Regular files of a GitHub archive, by path inside the repository."""
    files: dict[str, bytes] = {}
    try:
        stream = Limited(gzip.GzipFile(fileobj=io.BytesIO(archive)), limit)
        with tarfile.open(fileobj=io.BufferedReader(stream), mode="r|") as tar:
            for member in tar:
                name = member.name.partition("/")[2]  # below "<name>-<commit>/"
                if member.isfile() and name:
                    content = tar.extractfile(member)
                    files[name] = content.read() if content else b""
    except TooMuchData:
        raise _Unavailable("the archive unpacks to too much data") from None
    except (tarfile.TarError, EOFError, OSError, ValueError) as exc:
        raise _Unavailable(f"the archive could not be read ({type(exc).__name__})") from None
    return files


@dataclass
class _Tree:
    """The repository's file list: git's hash and the size of every file."""

    files: dict[str, tuple[str, int]] = field(default_factory=dict)
    complete: bool = False


def _tree(repo_path: str, ref: str) -> _Tree | None:
    try:
        data = GitHubClient(timeout=TIMEOUT_SECONDS).get_json(
            f"/repos/{repo_path}/git/trees/{urllib.parse.quote(ref, safe='')}", {"recursive": "1"}
        )
        files = {
            e["path"]: (e["sha"], int(e.get("size") or 0))
            for e in data["tree"]
            if e["type"] == "blob" and e["mode"] != "120000"  # links are never followed
        }
    except (GitHubError, KeyError, TypeError, ValueError):
        return None
    return _Tree(files, complete=not data.get("truncated"))


def _same(data: bytes, sha: str) -> bool:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest() == sha


def _as_stored(data: bytes, sha: str) -> bytes | None:
    """The file as git stores it, or None if the archive holds something else.

    With ``eol=crlf`` in ``.gitattributes`` only the line ends differ.
    """
    for version in (data, data.replace(b"\r\n", b"\n")):
        if _same(version, sha):
            return version
    return None


# --- what would be installed ------------------------------------------------------------


def in_scope(names: list[str], target: InstallTarget) -> list[str]:
    """The files the command installs: for skills only their folders."""
    if target.kind != "skills-add":
        return names
    if target.subpath:
        prefix = target.subpath.strip("/") + "/"
        names = [n for n in names if n.startswith(prefix)] or names
    folders = {n[: -len("SKILL.md")] for n in names if n.lower().rpartition("/")[2] == "skill.md"}
    wanted = {s.lower() for s in target.skills}
    if wanted and "*" not in wanted:
        chosen = {f for f in folders if f.rstrip("/").rpartition("/")[2].lower() in wanted}
        # A skill can be named differently from its folder: then look at all of them.
        folders = chosen if len(chosen) >= len(wanted) else folders
    if not folders or "" in folders:
        return names
    return [n for n in names if any(n.startswith(f) for f in folders)]


def _read_single(repo_path: str, ref: str, names: list[str]) -> dict[str, bytes]:
    deadline = time.monotonic() + SINGLE_SECONDS

    def read(name: str) -> bytes | None:
        if time.monotonic() > deadline:
            return None
        try:
            return _download(RAW_HOST, f"{repo_path}/{urllib.parse.quote(ref)}/{urllib.parse.quote(name)}", MAX_SINGLE_BYTES)
        except _Unavailable:
            return None

    with ThreadPoolExecutor(16) as pool:
        return {name: data for name, data in zip(names, pool.map(read, names)) if data is not None}


def _collect(target: InstallTarget, use_api: bool) -> tuple[dict[str, bytes], int, bool]:
    """Contents by path, how many files there are, and whether that list is certain."""
    repo_path, ref = target.repo.full_name, target.ref or "HEAD"
    if ".." in ref or ref.startswith("/"):  # never a valid git name
        raise _Unavailable("the branch name is not valid")
    tree = _tree(repo_path, ref) if use_api else None
    contents: dict[str, bytes] = {}
    if tree is None or sum(size for _, size in tree.files.values()) <= MAX_UNPACKED_BYTES:
        archive = _download(ARCHIVE_HOST, f"{repo_path}/tar.gz/{urllib.parse.quote(ref)}", MAX_ARCHIVE_BYTES)
        if archive is not None:
            contents = unpack(archive)
        elif tree is None:
            raise _Unavailable("too large to read before installing")
    if tree is None:
        names = in_scope(list(contents), target)
        return {n: contents[n] for n in names}, len(names), False

    names = in_scope(sorted(tree.files.keys() | contents.keys()), target)
    stored = {n: _as_stored(contents[n], tree.files[n][0]) for n in names if n in contents and n in tree.files}
    contents = {n: data for n, data in stored.items() if data is not None}
    missing: list[str] = []
    size = 0
    for name in sorted((n for n in names if n in tree.files and n not in contents), key=priority):
        size += tree.files[name][1]
        if len(missing) == MAX_SINGLE_FILES or size > MAX_SINGLE_TOTAL:
            break
        missing.append(name)
    contents |= _read_single(repo_path, ref, missing)
    return contents, sum(n in tree.files for n in names), tree.complete


# --- the limited process ------------------------------------------------------------------


def worker(args: list[str]) -> None:
    from agent_preflight.github import RepoRef

    spec = json.loads(args[0])
    target = InstallTarget(
        RepoRef(spec["owner"], spec["name"]), spec["kind"], None, spec["ref"], spec["subpath"], tuple(spec["skills"])
    )
    try:
        contents, total, certain = _collect(target, spec["use_api"])
    except _Unavailable as exc:
        say({"problem": str(exc)})
        return

    def read(name: str) -> str | None:
        data = contents.get(name)
        return None if data is None or len(data) > MAX_CONFIG_BYTES else data.decode("utf-8", errors="replace")

    autoruns = find_autoruns(contents, read)
    say({"total": total, "certain": certain, "autoruns": [[a.when, a.what, a.file] for a in autoruns]})
    own = target.repo.full_name
    for name in sorted(contents, key=priority):
        say({"findings": [f.to_dict() for f in scan_bytes(contents[name], name, FULL_FILE_BYTES, shipped=True, own=own)]})


@dataclass
class Peek:
    """What was learned about a repository before installing it."""

    report: Report
    read: int = 0
    total: int = 0
    certain: bool = True  # False: GitHub's file list was not available or was cut off
    problem: str | None = None  # why nothing could be read

    @property
    def complete(self) -> bool:
        return self.problem is None and self.certain and self.read >= self.total


def timed_peek(target: InstallTarget, seconds: float, use_api: bool = True) -> Peek:
    """Read and scan what ``target`` would install, for at most ``seconds``."""
    spec = {
        "owner": target.repo.owner, "name": target.repo.name, "kind": target.kind, "ref": target.ref,
        "subpath": target.subpath, "skills": target.skills, "use_api": use_api,
    }
    lines, finished = run_limited("peek", [json.dumps(spec)], seconds)
    result = Peek(Report(target=target.repo.url))
    if not lines:
        result.problem = "reading it failed" if finished else "there was not enough time"
        return result
    if "problem" in lines[0]:
        result.problem = lines[0]["problem"]
        return result
    result.total, result.certain = lines[0]["total"], lines[0]["certain"]
    result.report.autoruns = [AutoRun(*a) for a in lines[0]["autoruns"]]
    for line in lines[1:]:
        result.read += 1
        result.report.extend([f for f in map(Finding.from_dict, line["findings"]) if f is not None])
    result.report.extend(rules.correlate(result.report.findings))
    return result
