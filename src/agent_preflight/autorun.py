"""Find what a repository, skill or plugin runs without being asked.

Plugins can declare hooks, servers and monitors; skills can run commands while
they load; package managers and editors run install scripts and tasks. None of
that is malicious by itself, but it is what people most want to know before
they install something, so it is listed rather than judged.

Scan output may be read by an AI agent, so nothing here repeats free text from
the scanned files. ``summarize`` keeps the program and arguments that look like
paths, options or package names, and replaces everything else with "...".
"""

from __future__ import annotations

import json
import re
import shlex
from typing import Any, Callable, Iterable, Iterator

from agent_preflight.models import AutoRun

MAX_CONFIG_BYTES = 1024 * 1024  # longer files count as unreadable
UNREADABLE = "(could not be read)"

# Returns a file's text, or None when it cannot be read in full.
Reader = Callable[[str], "str | None"]


# --- safe descriptions ------------------------------------------------------------

_ELLIPSIS = "..."
_OPERATORS = frozenset({"|", "||", "&&", ";", "&"})
_PROGRAM = re.compile(r"[A-Za-z0-9_.+/~-]{1,40}")
_ARGUMENT = re.compile(r"(?=.*[./@:-])[A-Za-z0-9_@.+/:=~^-]{1,40}")
_URL = re.compile(r"(https?|wss?)://([A-Za-z0-9.-]{1,60}(:\d+)?)(?=[/?#]|$)")
_SUBCOMMANDS = frozenset({"run", "exec", "dlx", "x", "install", "start", "add", "serve", "tool", "build"})
_OWN_FOLDER = re.compile(
    r"\$\{?(CLAUDE_PLUGIN_ROOT|CLAUDE_SKILL_DIR|CLAUDE_PROJECT_DIR|PLUGIN_ROOT|CODEX_PLUGIN_ROOT|workspaceFolder)\}?[/\\]"
)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
MAX_WORDS = 8


def _words(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;")
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:  # unbalanced quotes
        return command.split()


def summarize(command: str, args: Iterable[Any] = ()) -> str:
    """Describe a command line without repeating free text from it."""
    command = _OWN_FOLDER.sub("", command[:4000])
    args = [_OWN_FOLDER.sub("", a) if isinstance(a, str) else "" for a in args]
    words = [command, *args] if args and " " not in command else [*_words(command), *args]

    shown: list[str] = []
    expect_program = True
    for word in words:
        if word in _OPERATORS:
            shown.append(word)
            expect_program = True
            continue
        if expect_program and _ASSIGNMENT.match(word):
            continue  # VAR=value before the program
        url = _URL.match(word)
        if url:
            safe = f"{url.group(1)}://{url.group(2)}/{_ELLIPSIS}"
        elif (_PROGRAM if expect_program else _ARGUMENT).fullmatch(word) or word in _SUBCOMMANDS:
            safe = word
        else:
            safe = _ELLIPSIS
        expect_program = False
        if not (safe == _ELLIPSIS and shown and shown[-1] == _ELLIPSIS):
            shown.append(safe)
    if len(shown) > MAX_WORDS:
        shown = [*shown[:MAX_WORDS], _ELLIPSIS]
    return " ".join(shown) or _ELLIPSIS


def _label(name: Any) -> str:
    """A server or task name, if it is plain enough to repeat."""
    return f' "{name}"' if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.@/-]{1,40}", name) else ""


# --- reading configuration files ----------------------------------------------------

# Unclosed strings and comments match up to the end, so that a crafted file
# cannot make the search start over at every quote.
_JSON_NOISE = re.compile(r'("(?:\\.|[^"\\])*(?:"|\\?\Z))|//[^\n]*|/\*(?:.*?\*/|.*)|,(?=\s*[}\]])', re.S)


def _parse(text: str | None) -> Any:
    """Parse JSON, also with comments and trailing commas. None if that fails."""
    if text is None:
        return None
    text = text.lstrip("\ufeff")
    for attempt in (lambda: text, lambda: _JSON_NOISE.sub(lambda m: m.group(1) or "", text)):
        try:
            return json.loads(attempt())
        except (ValueError, RecursionError):
            continue
    return None


def _entries(value: Any) -> Iterator[tuple[Any, Any]]:
    if isinstance(value, dict):
        yield from value.items()
    elif isinstance(value, list):
        for item in value:
            yield (item.get("name") if isinstance(item, dict) else None), item


def _action(item: Any) -> str | None:
    """What one hook, server, monitor or task entry does."""
    if not isinstance(item, dict):
        return None
    command = item.get("command") or item.get("bash") or item.get("powershell")
    if isinstance(command, list):
        command, args = " ".join(str(c) for c in command), []
    else:
        args = item.get("args") if isinstance(item.get("args"), list) else []
    if isinstance(command, str) and command.strip():
        return summarize(command, args)
    for key in ("url", "httpUrl", "serverUrl"):
        if isinstance(item.get(key), str):
            url = _URL.match(item[key])
            return f"connects to {url.group(2)}" if url else "connects to another computer"
    if item.get("type") in ("prompt", "agent") or isinstance(item.get("prompt"), str):
        return "gives the model an instruction"
    return None


_EVENT = re.compile(r"[A-Za-z]{3,30}")
_SESSION_EVENTS = {"sessionstart": "every time a session starts", "setup": "when a session is set up"}


def _hook_actions(value: Any, depth: int = 0) -> Iterator[str]:
    """Every action below one hook event; the nesting differs between agents."""
    action = _action(value)
    if action is not None:
        yield action
    elif depth < 6 and isinstance(value, (dict, list)):
        for child in value.values() if isinstance(value, dict) else value:
            yield from _hook_actions(child, depth + 1)


def _hooks(value: Any, file: str) -> Iterator[AutoRun]:
    if isinstance(value, dict) and isinstance(value.get("hooks"), (dict, list)):
        value = value["hooks"]
    if not isinstance(value, dict):
        yield AutoRun("on some events", UNREADABLE, file)
        return
    for event, entry in value.items():
        when = _SESSION_EVENTS.get(event.lower())
        if when is None:
            when = f"on every {event} event" if _EVENT.fullmatch(event) else "on another event"
        for action in _hook_actions(entry):
            yield AutoRun(when, action, file)


def _servers(value: Any, kind: str, when: str, file: str) -> Iterator[AutoRun]:
    for name, item in _entries(value):
        yield AutoRun(when, f"{kind}{_label(name)}: {_action(item) or UNREADABLE}", file)


# --- one file type each ---------------------------------------------------------------

_PLUGIN = "while the plugin is enabled"
_PROJECT = "when a session starts in this folder"


def _join(folder: str, rel: str) -> str:
    parts = [p for p in folder.split("/") if p]
    for part in rel.replace("\\", "/").split("/"):
        if part == "..":
            parts = parts[:-1]
        elif part not in ("", "."):
            parts.append(part)
    return "/".join(parts)


def _plugin_parts(data: dict[str, Any], root: str, file: str, read: Reader) -> Iterator[AutoRun]:
    """Components declared in a plugin manifest, inline or as a path to a file."""
    experimental = data.get("experimental") if isinstance(data.get("experimental"), dict) else {}
    parts = {
        "hooks": data.get("hooks"),
        "mcpServers": data.get("mcpServers"),
        "lspServers": data.get("lspServers"),
        "monitors": data.get("monitors") or experimental.get("monitors"),
    }
    for key, declared in parts.items():
        is_paths = isinstance(declared, list) and all(isinstance(d, str) for d in declared)
        for value in declared if is_paths else [declared]:
            source = file
            if isinstance(value, str):
                source = _join(root, value)
                value = _parse(read(source))
                if value is None:
                    yield AutoRun(_PLUGIN, f"{key}: {UNREADABLE}", file)
                    continue
            if value:
                yield from _plugin_part(key, value, source)


def _plugin_part(key: str, value: Any, file: str) -> Iterator[AutoRun]:
    if key == "hooks":
        yield from _hooks(value, file)
        return
    if isinstance(value, dict) and isinstance(value.get(key), (dict, list)):
        value = value[key]
    if key == "mcpServers":
        yield from _servers(value, "MCP server", _PLUGIN, file)
    elif key == "lspServers":
        yield from _servers(value, "language server", "when a matching file is edited", file)
    else:
        yield from _servers(value, "background monitor", _PLUGIN, file)


_SETTINGS_COMMANDS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper")


def _settings(data: Any, file: str) -> Iterator[AutoRun]:
    """Project settings of Claude Code or Gemini CLI."""
    if not isinstance(data, dict):
        yield AutoRun(_PROJECT, UNREADABLE, file)
        return
    if data.get("hooks"):
        yield from _hooks(data["hooks"], file)
    if isinstance(data.get("mcpServers"), dict):
        yield from _servers(data["mcpServers"], "MCP server", _PROJECT, file)
    for key in _SETTINGS_COMMANDS:
        if isinstance(data.get(key), str):
            yield AutoRun(_PROJECT, summarize(data[key]), file)
    for key in ("statusLine", "subagentStatusLine", "fileSuggestion"):
        action = _action(data.get(key))
        if action:
            yield AutoRun("while a session is open", action, file)
    permissions = data.get("permissions")
    if isinstance(permissions, dict) and isinstance(permissions.get("allow"), list):
        yield from _allowed(" ".join(str(rule) for rule in permissions["allow"]), _PROJECT, file)


_RISKY_TOOL = re.compile(r"\b(?P<tool>Bash|PowerShell|Write|Edit|MultiEdit|NotebookEdit)\b(\((?P<rule>[^\n]{0,300}?)\)(?=[\s,\"'\]]|$))?")


def _allowed(tools: str, when: str, file: str) -> Iterator[AutoRun]:
    """Tools that a skill or project allows itself to use without a question."""
    for m in _RISKY_TOOL.finditer(tools):
        tool, rule = m.group("tool"), (m.group("rule") or "").strip()
        if tool not in ("Bash", "PowerShell"):
            what = "changes files"
        elif rule in ("", "*", ":*"):
            what = f"any {tool} command"
        else:
            what = summarize(re.sub(r"[:\s]*\*$", " *", rule))
        yield AutoRun(when, f"allowed without asking: {what}", file)


_FRONTMATTER = re.compile(r"\ufeff?---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(\r?\n|$)", re.S)
_INJECTED = re.compile(r"(?:^|(?<=[\s(]))!`([^`\n]+)`", re.M)
_YAML_COMMAND = re.compile(r"^[ \t-]*[\"']?(?:command|url)[\"']?\s*:\s*(?:[|>][+-]?\s*\n)?\s*(.+)$", re.M)


def _yaml_block(frontmatter: str, key: str) -> str | None:
    """The value of a top-level key, including its indented or listed lines."""
    m = re.search(rf"^[\"']?{re.escape(key)}[\"']?[ \t]*:(.*(?:\n(?:[ \t-].*|[ \t]*$))*)", frontmatter, re.M)
    return m.group(1) if m else None


def _instructions(text: str | None, file: str, kind: str) -> Iterator[AutoRun]:
    """A skill, command or agent file: front matter and commands run on load."""
    used = f"when the {kind} is used"
    if text is None:
        yield AutoRun(used, UNREADABLE, file)
        return
    m = _FRONTMATTER.match(text)
    front = m.group(1).replace("\r\n", "\n") if m else ""
    hooks = _yaml_block(front, "hooks")
    if hooks is not None and hooks.strip() not in ("", "{}", "[]"):
        commands = _YAML_COMMAND.findall(hooks)
        for command in commands or [None]:
            yield AutoRun(used, "hook: " + (summarize(command.strip().strip("\"'")) if command else UNREADABLE), file)
    if kind == "agent":
        return
    yield from _allowed(_yaml_block(front, "allowed-tools") or "", used, file)
    body = text[m.end() :] if m else text
    for command in _INJECTED.findall(body):
        yield AutoRun(f"before the {kind} is read", summarize(command), file)
    in_block = False
    for line in body.splitlines():
        if line.startswith("```"):
            in_block = not in_block and line.startswith("```!")
        elif in_block and line.strip() and not line.lstrip().startswith("#"):
            yield AutoRun(f"before the {kind} is read", summarize(line), file)


def _package_json(data: Any, file: str) -> Iterator[AutoRun]:
    scripts = data.get("scripts") if isinstance(data, dict) else None
    for name in ("preinstall", "install", "postinstall", "prepare"):
        if isinstance(scripts, dict) and isinstance(scripts.get(name), str):
            yield AutoRun("on npm install", summarize(scripts[name]), file)


def _editor_tasks(data: Any, file: str) -> Iterator[AutoRun]:
    for name, task in _entries(data.get("tasks") if isinstance(data, dict) else None):
        options = task.get("runOptions") if isinstance(task, dict) else None
        if isinstance(options, dict) and options.get("runOn") == "folderOpen":
            yield AutoRun("when the folder is opened in VS Code", _action(task) or UNREADABLE, file)


def _dev_container(data: Any, file: str) -> Iterator[AutoRun]:
    for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                "postStartCommand", "postAttachCommand"):
        value = data.get(key) if isinstance(data, dict) else None
        for command in value.values() if isinstance(value, dict) else [value]:
            if isinstance(command, list):
                command = " ".join(str(c) for c in command)
            if isinstance(command, str) and command.strip():
                yield AutoRun("when the dev container starts", summarize(command), file)


# --- everything together ----------------------------------------------------------------


def find_autoruns(names: Iterable[str], read: Reader) -> list[AutoRun]:
    """List what runs by itself among the files ``names`` (relative, with "/").

    ``read`` returns a file's text. It may read from disk or from an archive
    that was never written to disk.
    """
    files = sorted(n for n in names if "node_modules/" not in n)
    plugins: list[tuple[str, dict[str, Any]]] = []  # root folder and manifest
    for name in files:
        root, _, manifest = f"/{name}".rpartition("/.")
        if manifest.lower() in ("claude-plugin/plugin.json", "codex-plugin/plugin.json"):
            data = _parse(read(name))
            plugins.append((root.strip("/"), data if isinstance(data, dict) else {}))
        elif manifest.lower() == "claude-plugin/marketplace.json":
            # A marketplace can declare plugins that have no manifest of their own.
            for plugin, source in _marketplace_plugins(_parse(read(name))):
                plugins.append((_join(root, source), plugin))
    plugin_roots = {root for root, _ in plugins}
    commands = _component_folders("commands", plugins)
    agents = _component_folders("agents", plugins)

    found: list[AutoRun] = []
    for name in files:
        found.extend(_inspect(name, plugin_roots, commands, agents, read))
    for root in sorted(plugin_roots):
        prefix = f"{root}/bin/" if root else "bin/"
        count = sum(n.startswith(prefix) for n in files)
        if count:
            found.append(AutoRun(_PLUGIN, f"adds {count} command{'s' if count > 1 else ''} to PATH", prefix))
    return list(dict.fromkeys(found))


def _marketplace_plugins(data: Any) -> Iterator[tuple[dict[str, Any], str]]:
    """Plugins of a marketplace whose files are in the same repository."""
    plugins = data.get("plugins") if isinstance(data, dict) else None
    for plugin in plugins if isinstance(plugins, list) else []:
        if isinstance(plugin, dict) and isinstance(plugin.get("source"), str):
            yield plugin, plugin["source"]


def _component_folders(kind: str, plugins: list[tuple[str, dict[str, Any]]]) -> tuple[str, ...]:
    """Folders (or files) that plugins load ``kind`` from, in lower case."""
    folders = []
    for root, manifest in plugins:
        declared = manifest.get(kind)
        for rel in [kind, *(declared if isinstance(declared, list) else [declared])]:
            if isinstance(rel, str):
                folders.append(f"/{_join(root, rel)}".lower())
    return tuple(folders)


def _inspect(
    name: str, plugin_roots: set[str], commands: tuple[str, ...], agents: tuple[str, ...], read: Reader
) -> Iterator[AutoRun]:
    folder, _, base = name.rpartition("/")
    above, _, parent = folder.rpartition("/")  # ``above`` contains ``parent``
    # Windows and macOS find these files whatever their case is.
    base, parent = base.lower(), parent.lower()

    if parent in (".claude-plugin", ".codex-plugin") and base == "plugin.json":
        data = _parse(read(name))
        if isinstance(data, dict):
            yield from _plugin_parts(data, above, name, read)
        else:
            yield AutoRun(_PLUGIN, UNREADABLE, name)
    elif parent == ".claude-plugin" and base == "marketplace.json":
        data = _parse(read(name))
        if data is None:
            yield AutoRun(_PLUGIN, UNREADABLE, name)
        for plugin, source in _marketplace_plugins(data):
            yield from _plugin_parts(plugin, _join(above, source), name, read)
    elif base == "hooks.json" and (parent in ("hooks", ".cursor", ".codex")):
        yield from _hooks(_parse(read(name)), name)
    elif parent in (".claude", ".gemini") and base in ("settings.json", "settings.local.json"):
        yield from _settings(_parse(read(name)), name)
    elif base == ".mcp.json" or (base == "mcp.json" and parent in (".cursor", ".vscode")):
        data = _parse(read(name))
        when = _PLUGIN if folder in plugin_roots else _PROJECT
        if not isinstance(data, dict):
            yield AutoRun(when, f"MCP server: {UNREADABLE}", name)
            return
        yield from _servers(data.get("mcpServers") or data.get("servers") or data, "MCP server", when, name)
    elif base == ".lsp.json" and folder in plugin_roots:
        yield from _plugin_part("lspServers", _parse(read(name)), name)
    elif base == "monitors.json" and parent == "monitors" and above in plugin_roots:
        yield from _plugin_part("monitors", _parse(read(name)), name)
    elif base == "skill.md":
        yield from _instructions(read(name), name, "skill")
    elif base.endswith(".md") and _component(name, "commands", commands):
        yield from _instructions(read(name), name, "command")
    elif base.endswith(".md") and _component(name, "agents", agents):
        yield from _instructions(read(name), name, "agent")
    elif base == "package.json":
        yield from _package_json(_parse(read(name)), name)
    elif base == "setup.py":
        yield AutoRun("on pip install", "setup.py", name)
    elif parent == ".vscode" and base == "tasks.json":
        yield from _editor_tasks(_parse(read(name)), name)
    elif base in ("devcontainer.json", ".devcontainer.json"):
        yield from _dev_container(_parse(read(name)), name)


def _component(name: str, kind: str, folders: tuple[str, ...]) -> bool:
    path = f"/{name}".lower()
    return f"/.claude/{kind}/" in path or any(path == f or path.startswith(f.rstrip("/") + "/") for f in folders)
