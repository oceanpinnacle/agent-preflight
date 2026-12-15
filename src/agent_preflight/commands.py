"""Find install targets inside a shell command line.

This is a best-effort parser for the commands an agent typically runs to pull
code: ``git clone``, ``gh repo clone``, ``npx skills add``, ``gh skill install``,
``claude plugin marketplace add`` and package installs from GitHub. It does
not try to be a full shell parser; anything it cannot read is left to the
static command rules and the agent's normal permission flow.

Both POSIX shells (the Bash tool) and PowerShell (the PowerShell tool on
Windows) are understood. The difference that matters here is the backslash:
an escape character in POSIX shells, a path separator in PowerShell.
"""

from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass

from agent_preflight.github import RepoRef, parse_repo

# Split a command line into simple commands. Quotes are not respected here,
# which is acceptable: a split inside quotes only produces extra fragments.
_SEPARATORS = re.compile(r"&&|\|\||[;\n|&]")
_ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PREFIX_COMMANDS = frozenset({"sudo", "env", "command", "nohup", "time", "exec"})
# Commands that change the working directory (POSIX and PowerShell names).
_CD_COMMANDS = frozenset({"cd", "chdir", "pushd", "sl", "set-location", "push-location"})
_CD_PATH_OPTS = frozenset({"-path", "-literalpath"})

BASH = "bash"
POWERSHELL = "powershell"

# git clone options that consume the following argument.
_GIT_CLONE_VALUE_OPTS = frozenset(
    {"-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--reference",
     "--reference-if-able", "--separate-git-dir", "-j", "--jobs", "-u", "--upload-pack",
     "--template", "--shallow-since", "--shallow-exclude", "--filter", "--server-option"}
)
_GIT_GLOBAL_VALUE_OPTS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace"})

_PACKAGE_MANAGERS = frozenset({"pip", "pip3", "uv", "pipx", "uvx", "npm", "pnpm", "yarn", "bun", "npx", "bunx"})
_NPM_LIKE = frozenset({"npm", "pnpm", "yarn", "bun"})
_GITHUB_IN_TOKEN = re.compile(r"github\.com[/:](?P<owner>[A-Za-z0-9][\w.-]*)/(?P<name>[A-Za-z0-9][\w.-]*)", re.I)
_GITHUB_PREFIX = re.compile(r"^github:", re.I)
_NPM_GITHUB_SHORTHAND = re.compile(r"^(github:)?(?P<owner>[A-Za-z0-9][\w.-]*)/(?P<name>[A-Za-z0-9][\w.-]*?)(#.*)?$")


@dataclass(frozen=True)
class InstallTarget:
    """A repository the command is about to fetch."""

    repo: RepoRef
    kind: str  # "git-clone", "skills-add", "plugin-marketplace", "package"
    # Directory the code will land in, when it can be determined (git clone).
    destination: str | None = None
    # Branch, tag or commit; None for the default branch.
    ref: str | None = None
    # For skills: the folder and the skill names that were asked for.
    subpath: str | None = None
    skills: tuple[str, ...] = ()


def _split_words(fragment: str, shell: str) -> list[str]:
    if shell == POWERSHELL:
        lexer = shlex.shlex(fragment, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = ""
        lexer.escape = ""  # C:\work\repo must keep its backslashes
        return list(lexer)
    return shlex.split(fragment, posix=True)


def split_commands(command: str, shell: str = BASH) -> list[list[str]]:
    """Split a command line into argv lists of simple commands."""
    result: list[list[str]] = []
    for fragment in _SEPARATORS.split(command):
        fragment = fragment.strip()
        if not fragment:
            continue
        try:
            argv = _split_words(fragment, shell)
        except ValueError:  # unbalanced quotes: fall back to a plain split
            argv = fragment.replace('"', " ").replace("'", " ").split()
        argv = _strip_prefixes(argv)
        if argv:
            result.append(argv)
    return result


def _strip_prefixes(argv: list[str]) -> list[str]:
    i = 0
    while i < len(argv) and (_ENV_ASSIGNMENT.match(argv[i]) or argv[i] in _PREFIX_COMMANDS):
        i += 1
    return argv[i:]


def _program(argv: list[str]) -> str:
    # Split on both separators: a Windows path must work on any host OS.
    name = re.split(r"[\\/]", argv[0])[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name


def _git_clone(argv: list[str], cwd: str | None) -> InstallTarget | None:
    # Skip git's global options (e.g. "git -C dir clone ...").
    i = 1
    git_dir = None
    while i < len(argv) and argv[i].startswith("-"):
        if argv[i] in _GIT_GLOBAL_VALUE_OPTS:
            if argv[i] == "-C" and i + 1 < len(argv):
                git_dir = argv[i + 1]
            i += 2
        else:
            i += 1
    if i >= len(argv) or argv[i] != "clone":
        return None

    positional: list[str] = []
    ref: str | None = None
    j = i + 1
    while j < len(argv):
        arg = argv[j]
        if arg == "--":
            positional.extend(argv[j + 1 :])
            break
        if arg.startswith("-"):
            if arg in ("-b", "--branch") and j + 1 < len(argv):
                ref = argv[j + 1]
            elif arg.startswith("--branch="):
                ref = arg.partition("=")[2]
            j += 2 if arg in _GIT_CLONE_VALUE_OPTS else 1
            continue
        positional.append(arg)
        j += 1
    if not positional:
        return None

    repo = parse_repo(positional[0])
    if repo is None:
        return None
    dest = positional[1] if len(positional) > 1 else repo.name
    base = cwd
    if git_dir:
        base = os.path.join(base, git_dir) if base else git_dir
    destination = os.path.normpath(os.path.join(base, dest)) if base else None
    return InstallTarget(repo, "git-clone", destination, ref or None)


def _gh_repo_clone(argv: list[str], cwd: str | None) -> InstallTarget | None:
    if len(argv) < 4 or argv[1:3] != ["repo", "clone"]:
        return None
    repo = parse_repo(argv[3])
    if repo is None:
        return None
    dest = argv[4] if len(argv) > 4 and not argv[4].startswith("-") else repo.name
    destination = os.path.normpath(os.path.join(cwd, dest)) if cwd else None
    return InstallTarget(repo, "git-clone", destination)


_GH_SKILL_VALUE_OPTS = frozenset({"--agent", "--dir", "--pin", "--scope"})


def _gh_skill_install(argv: list[str]) -> InstallTarget | None:
    """gh skill install <repository> [<skill[@version]> | <folder>] [--pin ref]."""
    if len(argv) < 4 or argv[1] not in ("skill", "skills") or argv[2] not in ("install", "add"):
        return None
    if any(a in ("--from-local", "--from-local=true") for a in argv):
        return None
    positional: list[str] = []
    ref: str | None = None
    i = 3
    while i < len(argv):
        name, has_value, value = argv[i].partition("=")
        if name in _GH_SKILL_VALUE_OPTS and not has_value:
            i += 1
            value = argv[i] if i < len(argv) else ""
        if name == "--pin":
            ref = value or None
        elif not name.startswith("-"):
            positional.append(argv[i])
        i += 1
    repo = parse_repo(positional[0]) if positional else None
    if repo is None:
        return None
    skill, _, version = positional[1].partition("@") if len(positional) > 1 else ("", "", "")
    if "/" in skill:
        return InstallTarget(repo, "skills-add", None, ref or version or None, skill.removesuffix("/SKILL.md"))
    return InstallTarget(repo, "skills-add", None, ref or version or None, None, (skill,) if skill else ())


def _first_repo_after(argv: list[str], start: int) -> RepoRef | None:
    for arg in argv[start:]:
        if arg.startswith("-"):
            continue
        return parse_repo(arg)
    return None


def _skills_add(argv: list[str]) -> InstallTarget | None:
    """npx skills add <spec>, pnpm dlx skills add <spec>, bunx skills add <spec>."""
    for i, arg in enumerate(argv):
        base = arg.split("@", 1)[0] if not arg.startswith("@") else arg
        if base == "skills" and i + 1 < len(argv) and argv[i + 1] in ("add", "install", "i"):
            return _skills_source(argv[i + 2 :])
    return None


_SKILL_OPTS = frozenset({"-s", "--skill"})
_SKILLS_LIST_OPTS = _SKILL_OPTS | {"-a", "--agent"}  # these take one or more values
_VERSION = re.compile(r"v?\d+\.\d+(\.\d+)?([-+][\w.-]+)?|[0-9a-f]{40}")


def _skills_source(args: list[str]) -> InstallTarget | None:
    """Parse ``<source> [--skill a b] [--agent x]`` like the skills installer does.

    Sources: ``owner/repo``, ``owner/repo/folder``, ``owner/repo@skill``,
    ``owner/repo#branch@skill``, ``github:owner/repo`` and GitHub URLs.
    """
    source: str | None = None
    skills: list[str] = []
    option: str | None = None
    for arg in args:
        if arg.startswith("-"):
            name, has_value, value = arg.partition("=")
            option = name if name in _SKILLS_LIST_OPTS and not has_value else None
            if has_value and name in _SKILL_OPTS:
                skills.append(value)
        elif option in _SKILL_OPTS:
            # "--skill x owner/repo" names the source last.
            if source is None and skills and _skills_spec(arg):
                source, option = arg, None
            else:
                skills.append(arg)
        elif option is not None and (source is not None or "/" not in arg):
            continue
        elif source is None:
            source = arg
    spec = _skills_spec(source) if source else None
    if spec is None:
        return None
    repo, ref, subpath, skill = spec
    return InstallTarget(repo, "skills-add", None, ref, subpath, tuple(skills + ([skill] if skill else [])))


def _skills_spec(source: str) -> tuple[RepoRef, str | None, str | None, str | None] | None:
    """(repository, ref, folder, skill) of one ``skills add`` source."""
    source, _, fragment = source.partition("#")
    ref, _, skill = fragment.partition("@")
    source = re.sub(r"^github:", "", source, flags=re.I)
    tree = re.match(r"(?i)^((?:https?://)?(?:www\.)?github\.com/[^/]+/[^/]+)/(?:tree|blob)/([^/?]+)(?:/([^?]+))?", source)
    short = re.match(r"^([\w.-]+/[\w.-]+)(?:@(.+)|/(.+?))?/?$", source)
    subpath: str | None = None
    if tree:
        source, ref, subpath = tree.group(1), ref or tree.group(2), tree.group(3)
    elif short and not source.lower().startswith(("github.com/", "www.github.com/")):
        source, subpath = short.group(1), short.group(3)
        if short.group(2) and _VERSION.fullmatch(short.group(2)):
            ref = ref or short.group(2)
        else:
            skill = skill or short.group(2) or ""
    repo = parse_repo(source)
    return (repo, ref or None, subpath, skill or None) if repo else None


def _claude_plugin(argv: list[str]) -> InstallTarget | None:
    """claude plugin marketplace add <owner/repo | url>."""
    if argv[1:4] == ["plugin", "marketplace", "add"]:
        repo = _first_repo_after(argv, 4)
        return InstallTarget(repo, "plugin-marketplace") if repo else None
    return None


def _package_ref(arg: str) -> str | None:
    """The branch, tag or commit in "...#ref" (npm) or "git+https://...@ref" (Python)."""
    source, _, fragment = arg.partition("#")
    if fragment and "=" not in fragment and not fragment.startswith("semver:"):
        return fragment
    m = re.search(r"github\.com[/:][^/\s]+/[^/@\s]+@([^\s]+)$", source, re.I)
    return m.group(1) if m else None


def _package_install(program: str, argv: list[str]) -> list[InstallTarget]:
    """Package installs whose source is a GitHub repository."""
    targets: list[InstallTarget] = []
    is_npm_install = program in _NPM_LIKE and len(argv) > 1 and argv[1] in ("install", "i", "add")
    for arg in argv[1:]:
        if arg.startswith("-"):
            continue
        m = _GITHUB_IN_TOKEN.search(arg)
        if m:
            repo = parse_repo(f"{m.group('owner')}/{m.group('name')}")
            if repo:
                targets.append(InstallTarget(repo, "package", None, _package_ref(arg)))
            continue
        if (is_npm_install or _GITHUB_PREFIX.match(arg)) and not arg.startswith("@"):
            m = _NPM_GITHUB_SHORTHAND.match(arg)
            if m:
                repo = parse_repo(f"{m.group('owner')}/{m.group('name')}")
                if repo:
                    targets.append(InstallTarget(repo, "package", None, _package_ref(arg)))
    return targets


def _cd_target(argv: list[str]) -> str | None:
    args = argv[1:]
    for i, arg in enumerate(args):
        if arg.lower() in _CD_PATH_OPTS:
            return args[i + 1] if i + 1 < len(args) else None
        if not arg.startswith("-"):
            return arg
    return None


def find_install_targets(command: str, cwd: str | None = None, shell: str = BASH) -> list[InstallTarget]:
    """Return every GitHub repository the command line is about to fetch."""
    targets: list[InstallTarget] = []
    current_dir = cwd
    for argv in split_commands(command, shell):
        program = _program(argv)

        if program in _CD_COMMANDS:
            target = _cd_target(argv)
            if target and current_dir is not None:
                current_dir = os.path.normpath(os.path.join(current_dir, os.path.expanduser(target)))
            continue

        found: list[InstallTarget] = []
        if program == "git":
            t = _git_clone(argv, current_dir)
            found = [t] if t else []
        elif program == "gh":
            t = _gh_repo_clone(argv, current_dir) or _gh_skill_install(argv)
            found = [t] if t else []
        elif program == "claude":
            t = _claude_plugin(argv)
            found = [t] if t else []
        elif program in _PACKAGE_MANAGERS:
            t = _skills_add(argv)
            found = [t] if t else _package_install(program, argv)

        for t in found:
            if t not in targets:
                targets.append(t)
    return targets
