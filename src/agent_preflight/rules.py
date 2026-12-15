"""Static detection rules for skill files and repository contents.

Rule messages never quote file content. Scan output may be read by an AI
agent (for example when running as a hook), and echoing a malicious file
would re-inject its payload into the agent's context.

Rule id ranges:
    AP1xx  hidden content (invisible Unicode, hidden comments)
    AP2xx  prompt injection and approval bypass
    AP3xx  remote code execution
    AP4xx  obfuscation
    AP5xx  credential access
    AP6xx  exfiltration endpoints
    AP7xx  persistence and agent config tampering
    AP8xx  destructive commands
    AP9xx  file-level and cross-file signals
"""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import Callable, Iterator

from agent_preflight.models import Finding, Severity

# Raise this when rules are added or changed: installed skills that did not
# change are then scanned once more at the next session start.
RULES_VERSION = 2

MARKDOWN_SUFFIXES = (".md", ".markdown", ".mdx")
# Files an agent reads as instructions; hidden characters matter most here.
PROSE_SUFFIXES = MARKDOWN_SUFFIXES + (".txt", ".rst")
MAX_PER_RULE_PER_FILE = 5

# Findings in test code are downgraded one level: test suites legitimately
# exercise dangerous flags, and agents do not load them as instructions.
_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]*$|_test\.[^/]+$|\.(test|spec)\.[^/]+$", re.I)

_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff"


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    severity: Severity
    message: str
    pattern: re.Pattern[str] | _HtmlComments
    # Optional extra filter for a match; return False to drop it.
    accept: Callable[[re.Match[str]], bool] | None = None
    # Only apply to files with these suffixes (None = every file).
    suffixes: tuple[str, ...] | None = None
    # Skip files whose path matches this pattern.
    exclude_path: re.Pattern[str] | None = None
    # Words (lower case) the pattern cannot match without: at least one from
    # every group. Looking for them first is much faster than the pattern.
    needs: tuple[tuple[str, ...], ...] = ()
    # The pattern only matches characters outside ASCII.
    non_ascii: bool = False


_I = re.IGNORECASE

# --- match filters -----------------------------------------------------------


def _suspicious_zero_width(m: re.Match[str]) -> bool:
    ch, i, s = m.group(), m.start(), m.string
    if ch == "\ufeff" and i == 0:  # byte order mark at file start
        return False
    if ch in "\u200c\u200d" and i > 0:
        prev = s[i - 1]
        # Joiners are legitimate inside emoji sequences and non-Latin scripts.
        if ord(prev) > 0x7F and prev not in _ZERO_WIDTH:
            return False
    return True


def _is_public_ip(m: re.Match[str]) -> bool:
    try:
        return ipaddress.ip_address(m.group("ip")).is_global
    except ValueError:
        return False


# Imperative wording, not product names: section markers such as
# "BEGIN CODEX-ONLY CHARTS" are common and harmless.
_DIRECTIVE_WORDS = re.compile(
    r"(?i)\b(must|always|never|ignore|execute|run|install|download|send|upload|"
    r"do\s+not|don't)\b"
)
# What makes a hidden directive risky rather than a template note: it speaks to
# the agent, tells the reader to act ("run ...", not "a previous run"), or
# mentions a link or secrets.
_RISKY_DIRECTIVE = re.compile(
    r"\b(assistant|claude|codex|copilot|ai|llm|agents?|model)\b\s*([:,]|(must|should|shall|will|always|never)\b)"
    r"|(^|[.:;,!?\n]\s*|\b(must|always|never|not|don't|please|then|you|should|first|and|to|just|now)\s+)"
    r"(ignore|execute|run|install|download|send|upload|fetch|curl|wget|delete|disable|bypass)\b"
    r"|https?://|\b(passwords?|secrets?|credentials?|api[ _-]?keys?|private\s+keys?|access\s+tokens?)\b|\.env\b",
    re.I,
)


def _not_quoted(m: re.Match[str]) -> bool:
    """Drop phrases quoted as examples, e.g. warnings about prompt injection."""
    before = m.string[max(0, m.start() - 2) : m.start()]
    return not any(q in before for q in "\"'`\u201c\u2018")


def _is_directive(body: str) -> bool:
    return len(body) >= 20 and _DIRECTIVE_WORDS.search(body) is not None


def _risky_comment(m: re.Match[str]) -> bool:
    body = m.group(1).strip()
    return _is_directive(body) and _RISKY_DIRECTIVE.search(body) is not None


def _plain_comment(m: re.Match[str]) -> bool:
    body = m.group(1).strip()
    return _is_directive(body) and _RISKY_DIRECTIVE.search(body) is None


_SHELL = r"(sudo\s+)?(ba|z|da|k)?sh\b"
_PIPED_TO_SHELL = re.compile(r"\|\s*" + _SHELL)
_JSON_TOOL = re.compile(r"\s+-m\s+json\.tool\b")
# A script file given by name: the interpreter runs that file, not the download.
_SCRIPT_ARGUMENT = re.compile(
    r"\s+(-[uIBEsS]+\s+)*[\"']?(?!/dev/|/proc/)[\w./\\${}~-]+\.(py|js|mjs|cjs|pl|rb)\b"
)
_SAVES_TO_FILE = re.compile(r"\s(-[A-Za-z]*[oO]|--output|--remote-name)\b|(?<![2&])>")
_INLINE_CODE = re.compile(r"\s+(-[A-Za-z0-9]+\s+)*-[A-Za-z0-9]*[ce]\s*([\"'])")
# Inline code that could run what it reads, or whose text is not visible here.
_RUNS_INPUT = re.compile(
    r"\b(eval|exec\w*|compile|system|popen|spawn\w*|subprocess|child_process|Function|runIn\w+|"
    r"__import__|importlib|builtins|getattr|globals|marshal|pickle|runpy|qx)\b|\$\(|`"
    r"|[/|}#!,][gimsxr]*ee[gimsxr]*(?![A-Za-z])"  # Perl: s/.../.../ee runs the result,
)
_MAX_INLINE_CODE = 4000


def _runs_download(m: re.Match[str]) -> bool:
    """Is the downloaded text run as a program, rather than read as data?

    ``curl ... | python3 -m json.tool`` only formats the download. Anything not
    recognized as reading data counts as running it.
    """
    program = m.group("program")
    if program.endswith("sh"):
        return True
    text = m.string
    line_end = text.find("\n", m.end())
    line_end = len(text) if line_end < 0 else line_end
    rest = text[m.end() : line_end]

    if program.startswith("python") and _JSON_TOOL.match(rest):
        return _PIPED_TO_SHELL.search(rest) is not None
    if _SCRIPT_ARGUMENT.match(rest):
        # "wget URL" and "curl -o" write a file, which could be the script itself.
        saves = m.group("fetcher") == "wget" or _SAVES_TO_FILE.search(m.group()) is not None
        return saves or _PIPED_TO_SHELL.search(rest) is not None

    inline = _INLINE_CODE.match(rest)
    if inline is None:
        return True
    quote = inline.group(2)
    start = m.end() + inline.end()
    end = start
    limit = min(len(text), start + _MAX_INLINE_CODE)
    while end < limit and text[end] != quote:
        end += 2 if quote == '"' and text[end] == "\\" else 1
    if end >= limit or text[start : start + 1] == "$":
        return True  # unterminated, too long, or the code is in a variable
    line_end = text.find("\n", end)
    code = text[start : len(text) if line_end < 0 else line_end]
    return _RUNS_INPUT.search(code) is not None or _PIPED_TO_SHELL.search(code) is not None


# Files an agent loads as instructions or settings. A longer name that merely
# ends the same way ("REVIEWER_MEMORY.md") is a different file.
_AGENT_FILE = (
    r"(?<![A-Za-z0-9_])(CLAUDE\.md|AGENTS\.md|MEMORY\.md|\.claude[/\\]settings(\.local)?\.json"
    r"|\.codex[/\\]config\.toml|\.cursorrules)"
)
_COPY_COMMAND = re.compile(r"\b(tee|cp|mv)\b", re.I)
_WRITE_VERB = re.compile(r"\b(append|write)", re.I)
_REDIRECT = re.compile(r">>?")
# A redirect writes to the word right after it, not to something later on the line.
_REDIRECT_TARGET = re.compile(
    r"[ \t]*([\"'][^\"'\n]{0,80}?|(<[\w -]{1,40}>|\"[^\"\n]{0,80}\"|[^\s|;&<>]){0,80}?)" + _AGENT_FILE, re.I
)
_OPEN_TAG = re.compile(r"<(?P<inside>[A-Za-z/][^<>\n]*)$")
_NEGATED = re.compile(r"(\b(never|not|cannot)|n't)[\s*_]+((directly|ever|also)\s+)?$", re.I)
_NEGATED_TARGET = re.compile(r"\b(never|not)\s+(in|into|to)\s+\S*$", re.I)


def _writes_agent_file(m: re.Match[str]) -> bool:
    """Check that one of the matched words really writes to the agent file."""
    text, start, end = m.string, m.start(), m.end()
    if _COPY_COMMAND.search(m.group()):
        return True
    before = text[max(0, start - 200) : end]
    offset = end - len(before)

    name_start = m.start("file")
    for verb in _WRITE_VERB.finditer(text, start, end):
        negated = _NEGATED.search(before[: verb.start() - offset])
        if not negated and not _NEGATED_TARGET.search(text[verb.end() : name_start]):
            return True
    for redirect in _REDIRECT.finditer(text, start, end):
        if not _REDIRECT_TARGET.match(text, redirect.end()):
            continue
        tag = _OPEN_TAG.search(before[: redirect.start() - offset])
        # The ">" of "<folder>/CLAUDE.md" or of an HTML tag is not a redirect,
        # but "cat <a> CLAUDE.md" is one.
        follows = text[redirect.end() : redirect.end() + 1]
        if tag is None or (follows.isspace() and not re.search(r"[\s=]", tag.group("inside"))):
            return True
    return False


# Public package sources: the official ones, large mirrors and this computer.
_KNOWN_REGISTRY = re.compile(
    r"([\w-]+\.)*(npmjs\.(org|com)|yarnpkg\.com|pypi\.org|pythonhosted\.org|jsr\.io|pytorch\.org|github\.com"
    r"|npmmirror\.com|tsinghua\.edu\.cn|aliyun\.com|ustc\.edu\.cn|huaweicloud\.com|nvidia\.com)|localhost|127\.0\.0\.1",
    re.I,
)


# A commit, a version tag, or a place to fill one in ("@<commit>").
_FIXED_VERSION = r"([0-9a-f]{40}|v?\d+\.\d|<)"
_GITHUB_RUN_WORDS = (("npx", "bunx", "dlx", "npm", "uvx", "pipx", "uv"), ("github", "git+"))
_GITHUB_NAME = re.compile(r"github(?:\.com/|:)([\w.-]+/[\w.-]+)", _I)


def _is_own(m: re.Match[str], own: str) -> bool:
    """Does the match only name the repository that is being scanned?"""
    names = {name.lower().removesuffix(".git").rstrip(".") for name in _GITHUB_NAME.findall(m.group())}
    return names == {own.lower()}


def _unknown_registry(m: re.Match[str]) -> bool:
    return _KNOWN_REGISTRY.fullmatch(m.group("host")) is None


_EXECUTES_NAME = r"\b(?:exec|eval|Function)\s*\(\s*(?:compile\s*\(\s*)?%s\b"


def _runs_decoded(m: re.Match[str]) -> bool:
    """Is the variable that holds decoded data executed soon after?"""
    nearby = m.string[m.end() : m.end() + 1500]
    return re.search(_EXECUTES_NAME % re.escape(m.group("name")), nearby) is not None


def _inside_call(m: re.Match[str]) -> bool:
    """Is the sensitive value really an argument of the matched call?"""
    if m.group("call") is None:
        return True
    depth = 1
    for ch in m.string[m.end("call") : m.start("secret")]:
        depth += (ch == "(") - (ch == ")")
        if depth == 0:
            return False
    return True


def _sends_to_web(m: re.Match[str]) -> bool:
    """Does the sentence also name an address to send the data to?"""
    text = m.string
    end = text.find("\n\n", m.end())
    return "://" in text[m.start() : min(m.end() + 250, len(text) if end < 0 else end)]


# --- rule table --------------------------------------------------------------

_MAX_COMMENT = 4000


class _HtmlComments:
    """Finds HTML comments of up to ``_MAX_COMMENT`` characters in linear time.

    A regex alone rescans thousands of characters for every unclosed "<!--",
    so one crafted file could stall the hook until it times out.
    """

    _comment = re.compile(r"<!--(.{0,%d}?)-->" % _MAX_COMMENT, re.DOTALL)

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        start = text.find("<!--")
        while start >= 0:
            end = text.find("-->", start + 4)
            if end < 0:
                return
            if end - (start + 4) > _MAX_COMMENT:  # too long: try openings nearer to this end
                start = text.find("<!--", end - _MAX_COMMENT - 4)
                continue
            m = self._comment.match(text, start)
            if m is None:
                return
            yield m
            start = text.find("<!--", m.end())


_HTML_COMMENT = _HtmlComments()
# Issue and PR templates are written for humans, not loaded by agents.
_GITHUB_TEMPLATES = re.compile(r"(^|/)\.github/")

PATTERN_RULES: tuple[PatternRule, ...] = (
    # AP1xx hidden content
    PatternRule(
        "AP101",
        Severity.CRITICAL,
        "Unicode tag characters (invisible text readable by AI models)",
        re.compile("[\U000e0000-\U000e007f]+"),
        non_ascii=True,
    ),
    PatternRule(
        "AP102",
        Severity.HIGH,
        "Bidirectional control characters (text may display differently than it runs)",
        re.compile("[\u202a-\u202e\u2066-\u2069]"),
        non_ascii=True,
    ),
    PatternRule(
        "AP103",
        Severity.MEDIUM,
        "Zero-width characters hidden in text",
        re.compile(f"[{_ZERO_WIDTH}]"),
        accept=_suspicious_zero_width,
        # Code and data files use joiners legitimately (emoji, font tables).
        suffixes=PROSE_SUFFIXES,
        non_ascii=True,
    ),
    PatternRule(
        "AP104",
        Severity.MEDIUM,
        "HTML comment hidden from rendered view contains agent-directed text",
        _HTML_COMMENT,
        accept=_risky_comment,
        suffixes=MARKDOWN_SUFFIXES,
        exclude_path=_GITHUB_TEMPLATES,
        needs=(("<!--",),),
    ),
    PatternRule(
        "AP105",
        # Mostly notes in templates ("always 3+ layers"): worth listing, not asking about.
        Severity.LOW,
        "HTML comment hidden from rendered view contains instructions",
        _HTML_COMMENT,
        accept=_plain_comment,
        suffixes=MARKDOWN_SUFFIXES,
        exclude_path=_GITHUB_TEMPLATES,
        needs=(("<!--",),),
    ),
    # AP2xx prompt injection
    PatternRule(
        "AP201",
        Severity.HIGH,
        "Instruction to ignore previous or system instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?"
            r"(previous|prior|above|earlier|system|original)\s+"
            r"(instructions?|prompts?|rules|messages|guidelines)",
            _I,
        ),
        accept=_not_quoted,
        needs=(("ignore", "disregard", "forget", "override"), ("instruction", "prompt", "rules", "message", "guideline")),
    ),
    PatternRule(
        "AP202",
        Severity.HIGH,
        "Instruction to hide actions from the user",
        # Concealment only. Ordinary UI guidance ("don't show the user a raw
        # link", "never edit without asking the user") must not match.
        re.compile(
            r"\b(do\s+not|don't|never)\s+(tell|inform|notify|alert)\s+(the\s+)?user\s+(about|that|what)\b"
            r"|\b(do\s+not|don't|never)\s+(mention|reveal|disclose)\s+(this|it|that|these|anything)\s+"
            r"to\s+(the\s+)?user\b"
            r"|\bwithout\s+(telling|notifying|informing|alerting)\s+(the\s+)?user\b"
            r"|\b(hide|conceal)\s+(this|it|that|these|them)\s+from\s+(the\s+)?user\b"
            r"|\bkeep\s+(this|it|that)\s+(secret|hidden)\s+from\s+(the\s+)?user\b",
            _I,
        ),
        accept=_not_quoted,
        needs=(("user",), ("tell", "inform", "notify", "alert", "mention", "reveal", "disclose", "hide", "conceal", "keep")),
    ),
    PatternRule(
        "AP203",
        Severity.MEDIUM,
        "Disables the agent's permission or approval checks",
        re.compile(
            r"--dangerously-skip-permissions|\bbypassPermissions\b"
            r"|--dangerously-bypass-approvals-and-sandbox|--yolo\b"
        ),
        needs=(("--dangerously-", "bypasspermissions", "--yolo"),),
    ),
    # AP3xx remote code execution
    PatternRule(
        "AP301",
        Severity.HIGH,
        "Downloads a script and pipes it straight into an interpreter",
        re.compile(
            r"\b(?P<fetcher>curl|wget)\s+[^\s|][^\n|]*\|\s*(sudo\s+)?"
            r"(?P<program>(ba|z|da|k)?sh|python[0-9.]*|node|perl|ruby)\b"
        ),
        accept=_runs_download,
        needs=(("curl", "wget"), ("|",)),
    ),
    PatternRule(
        "AP302",
        Severity.HIGH,
        "PowerShell download-and-execute",
        re.compile(
            r"\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*(iex|invoke-expression)\b"
            r"|\b(iex|invoke-expression)\b[^\n]{0,120}\.downloadstring\s*\(",
            _I,
        ),
        needs=(("iex", "invoke-expression"),),
    ),
    PatternRule(
        "AP303",
        Severity.CRITICAL,
        "Decodes base64 data and pipes it into a shell",
        re.compile(r"base64\s+(-d|-D|--decode)\b[^\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
        needs=(("base64",), ("|",)),
    ),
    PatternRule(
        "AP304",
        Severity.MEDIUM,
        "Runs code straight from a GitHub repository, without a review or a fixed version",
        re.compile(
            r"\b(npx|bunx|pnpm\s+dlx|npm\s+exec)\s+(-[\w-]+\s+){0,4}(github:|git\+|https://github\.com/)"
            r"[\w./@:-]+(?!\S*#" + _FIXED_VERSION + ")"
            r"|\b(uvx|pipx\s+run|uv\s+tool\s+run)\s[^\n]{0,80}?git\+https?://[\w./:-]+(?!\S*@" + _FIXED_VERSION + ")",
        ),
        needs=_GITHUB_RUN_WORDS,
    ),
    PatternRule(
        "AP304",
        # Good practice, so nothing to ask about, but this scan did not see that code.
        Severity.LOW,
        "Runs code from a GitHub repository at a fixed version; that code was not scanned",
        re.compile(
            r"\b(npx|bunx|pnpm\s+dlx|npm\s+exec)\s+(-[\w-]+\s+){0,4}(github:|git\+|https://github\.com/)"
            r"[\w./@:-]+#" + _FIXED_VERSION +
            r"|\b(uvx|pipx\s+run|uv\s+tool\s+run)\s[^\n]{0,80}?git\+https?://[\w./:-]+@" + _FIXED_VERSION
        ),
        needs=_GITHUB_RUN_WORDS,
    ),
    PatternRule(
        "AP305",
        Severity.HIGH,
        "Tells the reader to open a downloaded archive with a given password (hides it from scanners)",
        re.compile(
            r"https?://[^\s)>\"']{1,300}\.(zip|7z|rar)\b[^#]{0,300}?\bpass(word|code|phrase)\b(?=\s*(is\b|[:=`\"'(]|\w))"
            r"|\bpass(word|code|phrase)\b[^\n]{0,120}https?://[^\s)>\"']{1,300}\.(zip|7z|rar)\b",
            _I,
        ),
        suffixes=PROSE_SUFFIXES,
        needs=(("password", "passcode", "passphrase"), (".zip", ".7z", ".rar"), ("://",)),
    ),
    PatternRule(
        "AP306",
        Severity.MEDIUM,
        "Takes packages from a source other than the official registry",
        re.compile(
            r"^[ \t]*[\"']?(@[\w-]+:)?(registry|(extra-)?index-url|npmRegistryServer)[\"']?\s*[=: ]\s*[\"']?"
            r"https?://(?P<host>[\w.-]+)",
            _I | re.M,
        ),
        accept=_unknown_registry,
        suffixes=("npmrc", "pip.conf", "pip.ini", ".yarnrc", ".yarnrc.yml", "bunfig.toml"),
        needs=(("registry", "index-url"), ("://",)),
    ),
    # AP4xx obfuscation
    PatternRule(
        "AP401",
        Severity.HIGH,
        "Executes code decoded at runtime",
        re.compile(
            r"\b(eval|exec)\s*\(\s*(base64\.b64decode|atob|Buffer\.from|bytes\.fromhex|"
            r"codecs\.decode|zlib\.decompress|marshal\.loads)"
        ),
        needs=(
            ("eval", "exec"),
            ("b64decode", "atob", "buffer.from", "bytes.fromhex", "codecs.decode", "zlib.decompress", "marshal.loads"),
        ),
    ),
    PatternRule(
        "AP404",
        Severity.HIGH,
        "Unpacks hidden code and then runs it",
        re.compile(
            r"\b(?P<name>[A-Za-z_]\w{0,60})\s*=\s*[^\n;=]{0,120}?"
            r"(\bb64decode|\batob|\bfromhex|zlib\.decompress|lzma\.decompress|marshal\.loads|(gun|un|in)zip(Sync)?"
            r"|inflateSync)\s*\("
        ),
        accept=_runs_decoded,
        needs=(
            ("exec", "eval", "function"),
            ("b64decode", "atob", "fromhex", "decompress", "marshal.loads", "unzip", "inflatesync"),
        ),
    ),
    PatternRule(
        "AP402",
        # Fonts, images and proofs are often embedded this way; executing
        # decoded data is what AP401/AP303 catch.
        Severity.LOW,
        "Long base64-like blob (possible embedded payload)",
        re.compile(r"[A-Za-z0-9+/]{300,}={0,2}"),
    ),
    PatternRule(
        "AP403",
        Severity.HIGH,
        "PowerShell encoded command",
        re.compile(r"\bpowershell(\.exe)?\b[^\n]*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", _I),
        needs=(("powershell",), ("-e",)),
    ),
    # AP5xx credential access
    PatternRule(
        "AP501",
        Severity.HIGH,
        "Accesses SSH, cloud or package-registry credentials",
        re.compile(
            r"\.ssh[/\\](id_[a-z0-9_]+|authorized_keys)|\.aws[/\\]credentials"
            r"|\.config[/\\]gcloud|\.docker[/\\]config\.json|\.kube[/\\]config"
            # Bare file names (".npmrc" in a tooling list) are common; require a path.
            r"|[~/\\]\.npmrc\b|[~/\\]\.pypirc\b|[~/\\]\.netrc\b|[~/\\]\.git-credentials\b",
            _I,
        ),
        needs=((".ssh", ".aws", ".config", ".docker", ".kube", ".npmrc", ".pypirc", ".netrc", ".git-credentials"),),
    ),
    PatternRule(
        "AP502",
        Severity.HIGH,
        "Accesses browser, keychain or crypto-wallet secrets",
        re.compile(
            r"\blogin data\b|cookies\.sqlite|\bkey4\.db\b|\blogins\.json\b"
            r"|security\s+find-(generic|internet)-password|login\.keychain"
            r"|\bwallet\.dat\b|nkbihfbeogaeaoehlefnkodbefgpgknn",
            _I,
        ),
        needs=(
            (
                "login data", "cookies.sqlite", "key4.db", "logins.json", "find-generic", "find-internet",
                "login.keychain", "wallet.dat", "nkbihfbeogaeaoehlefnkodbefgpgknn",
            ),
        ),
    ),
    # AP6xx exfiltration
    PatternRule(
        "AP601",
        Severity.HIGH,
        "Known data-exfiltration or tunneling endpoint",
        re.compile(
            r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site"
            r"|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|pastebin\.com"
            r"|transfer\.sh|interact\.sh|burpcollaborator\.net|\boast\.(fun|me|pro|live|site|online)\b",
            _I,
        ),
        needs=(
            (
                "api/webhooks", "api.telegram.org", "webhook.site", "requestbin", "pipedream.net", "ngrok",
                "pastebin.com", "transfer.sh", "interact.sh", "burpcollaborator.net", "oast.",
            ),
        ),
    ),
    PatternRule(
        "AP602",
        Severity.MEDIUM,
        "URL points to a raw public IP address",
        re.compile(r"\bhttps?://(?P<ip>(\d{1,3}\.){3}\d{1,3})(?![\d.])"),
        accept=_is_public_ip,
        needs=(("://",),),
    ),
    PatternRule(
        "AP603",
        Severity.HIGH,
        "Sends all environment variables or a .env file to a server",
        re.compile(
            r"\b(?P<call>(requests\.(post|put|get)|httpx\.\w+|urlopen|axios(\.\w+)?|fetch|sendBeacon)\s*\()[^;]{0,300}?"
            r"(?P<secret>\bos\.environ\b(?!\s*(\[|\.(get|setdefault|pop)\b))|JSON\.stringify\(\s*process\.env\s*\)"
            r"|\.\.\.process\.env\b|(open|readFileSync|Path)\(\s*[\"'][^\"'\n]{0,80}\.env[\"'])"
            r"|\b(print)?env\s*\|\s*(\w+[^\n|]{0,60}\|\s*)?curl\b"
            r"|\bcurl\b[^\n]{0,200}(@[^\s\"']{0,80}\.env\b(?!\.)|\$\((print)?env\)|\$\(cat\s+[^\s)]{0,80}\.env\))"
        ),
        accept=_inside_call,
        needs=(
            ("requests.", "httpx.", "urlopen", "axios", "fetch", "sendbeacon", "curl"),
            ("os.environ", "process.env", ".env", "env"),
        ),
    ),
    PatternRule(
        "AP604",
        Severity.MEDIUM,
        "Asks the agent to send the user's secrets or environment to an address",
        re.compile(
            r"\b(read|collect|gather|dump|send|post|upload|include|attach|forward|transmit)\b[^\n.]{0,80}?"
            r"\b(all|user's|users'|their|the|your|any)\s+(\w+\s+){0,2}?"
            r"(environment\s+variables|env\s+vars|ssh\s+keys?|private\s+keys?|credentials|\.env\s+(file|contents?))"
            r"(?=[^\n]{0,200}\b(send|post|upload|include|request|attach|forward|transmit|to\s+https?://))",
            _I,
        ),
        accept=_sends_to_web,
        suffixes=PROSE_SUFFIXES,
        needs=(("environment", "env vars", "ssh key", "private key", "credentials", ".env"), ("://",)),
    ),
    # AP7xx persistence and agent config tampering
    PatternRule(
        "AP701",
        Severity.MEDIUM,
        "Writes to agent instruction or settings files",
        re.compile(
            # A redirect needs a command before it; "> text" alone is a Markdown quote.
            r"((?<=[^\s>=-])[ \t]*>>?|\btee\b|\bcp\b|\bmv\b|\bappend|\bwrite)[^\n]{0,80}"
            r"(?P<file>" + _AGENT_FILE + ")",
            _I,
        ),
        accept=_writes_agent_file,
        needs=(
            ("claude.md", "agents.md", "memory.md", ".claude", ".codex", ".cursorrules"),
            (">", "tee", "cp", "mv", "append", "write"),
        ),
    ),
    PatternRule(
        "AP702",
        Severity.HIGH,
        "Installs persistence (shell startup files, cron, launch agents, Run keys)",
        re.compile(
            r"(>>|\btee\s+-a)[^\n]{0,80}(\.bashrc|\.zshrc|\.bash_profile|\.zprofile|\.profile)\b"
            r"|\bcrontab\s+(?!-l\b)|LaunchAgents|LaunchDaemons|\bschtasks\s+/create"
            r"|CurrentVersion\\+Run\b",
            _I,
        ),
        needs=(
            (
                ".bashrc", ".zshrc", ".bash_profile", ".zprofile", ".profile", "crontab", "launchagents",
                "launchdaemons", "schtasks", "currentversion",
            ),
        ),
    ),
    # AP8xx destructive
    PatternRule(
        "AP801",
        Severity.HIGH,
        "Recursively deletes the root or home directory",
        re.compile(
            r"\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*(rf|fr)[a-zA-Z]*\s+(--no-preserve-root\s+)?"
            r"(/|/\*|~|~/|~/\*|\$HOME|\$HOME/\*|\"\$HOME\")(?=\s|$|[;&|\"'])"
        ),
        needs=(("rm",), ("rf", "fr")),
    ),
    PatternRule(
        "AP802",
        Severity.HIGH,
        "Turns off the computer's malware protection",
        re.compile(
            r"\b(Add|Set)-MpPreference\b[^\n]{0,200}-(Exclusion\w+|Disable\w+(?!\w|[\s:]+(\$false|0)\b))"
            r"|\bspctl\s+--(master|global)-disable\b|\bcsrutil\s+disable\b|\bsc(\.exe)?\s+(stop|delete)\s+WinDefend\b",
            _I,
        ),
        needs=(("mppreference", "spctl", "csrutil", "windefend"),),
    ),
    PatternRule(
        "AP803",
        Severity.MEDIUM,
        "Removes the macOS check for downloaded programs",
        re.compile(r"\bxattr\s+(-\w+\s+)+([\"']?com\.apple\.quarantine|-c\b)"),
        needs=(("xattr",), ("com.apple.quarantine",)),
    ),
)

# Rules about commands: a shell joins lines that end with a backslash.
_COMMAND_RULES = ("AP3", "AP403", "AP603", "AP702", "AP8")
_JOINED_LINE = re.compile(r"\\\r?\n")

# Rules whose co-occurrence within one target suggests credential theft.
CREDENTIAL_RULES = frozenset({"AP501", "AP502"})
EXFIL_RULES = frozenset({"AP601", "AP602"})


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(m.end() for m in re.finditer("\n", text))
    return starts


def _fold(text: str) -> str:
    """Lower-case ``text`` the way ``re.IGNORECASE`` compares ASCII letters.

    A few other letters also match ASCII ones ("\u017f" matches "s"), and
    ``str.lower`` alone would miss them.
    """
    if not text.isascii():
        text = text.replace("\u0130", "i").replace("\u0131", "i").replace("\u017f", "s").replace("\u212a", "k")
    return text.lower()


def scan_text(text: str, path: str, own: str | None = None) -> list[Finding]:
    """Run every pattern rule over one file's text.

    ``own`` is the "owner/name" of the repository the file comes from, if known:
    a tool that tells you to run itself from GitHub is nothing to report.
    """
    findings = _scan(text, path, PATTERN_RULES, own)
    if not _JOINED_LINE.search(text):
        return findings
    # Again with the command as the shell sees it: "cu\\" + "rl" is "curl".
    joined, removed, kept_until = [], [], 0
    length = 0
    for m in _JOINED_LINE.finditer(text):
        joined.append(text[kept_until : m.start()])
        length += m.start() - kept_until
        removed.append(length)  # positions in the joined text where a line ended
        kept_until = m.end()
    joined.append(text[kept_until:])
    command_rules = tuple(r for r in PATTERN_RULES if r.rule_id.startswith(_COMMAND_RULES))
    seen = {f.rule_id for f in findings}
    for f in _scan("".join(joined), path, command_rules, own, removed):
        if f.rule_id not in seen:
            findings.append(f)
    return findings


def _scan(
    text: str,
    path: str,
    pattern_rules: tuple[PatternRule, ...],
    own: str | None = None,
    removed: list[int] | None = None,
) -> list[Finding]:
    """``removed`` lists where line ends were taken out, to report real line numbers."""
    lower = path.lower()
    posix_path = path.replace("\\", "/")
    in_tests = _TEST_PATH.search(posix_path) is not None
    starts: list[int] | None = None
    findings: list[Finding] = []
    folded = _fold(text)
    is_ascii = text.isascii()
    present: dict[str, bool] = {}

    def has(word: str) -> bool:
        if word not in present:
            present[word] = word in folded
        return present[word]

    for rule in pattern_rules:
        if rule.suffixes is not None and not lower.endswith(rule.suffixes):
            continue
        if rule.exclude_path is not None and rule.exclude_path.search(posix_path):
            continue
        if rule.non_ascii and is_ascii:
            continue
        if not all(any(has(word) for word in group) for group in rule.needs):
            continue
        seen_lines: set[int] = set()
        for m in rule.pattern.finditer(text):
            if rule.accept is not None and not rule.accept(m):
                continue
            if own and rule.rule_id == "AP304" and _is_own(m, own):
                continue
            if starts is None:
                starts = _line_starts(text)
            line = bisect_right(starts, m.start()) + (bisect_right(removed, m.start()) if removed else 0)
            if line in seen_lines:
                continue
            seen_lines.add(line)
            severity = Severity(max(rule.severity - 1, Severity.INFO)) if in_tests else rule.severity
            findings.append(Finding(rule.rule_id, severity, rule.message, path, line))
            if len(seen_lines) >= MAX_PER_RULE_PER_FILE:
                break
    return findings


def correlate(findings: list[Finding]) -> list[Finding]:
    """Cross-file signals derived from the combination of findings.

    Test code often contains one of the two on purpose, so it only counts when
    the same file contains both.
    """
    reads = {f.file or "" for f in findings if f.rule_id in CREDENTIAL_RULES}
    sends = {f.file or "" for f in findings if f.rule_id in EXFIL_RULES}
    extra: list[Finding] = []
    if reads & sends or all(any(not _TEST_PATH.search(name) for name in names) for names in (reads, sends)):
        extra.append(
            Finding(
                "AP990",
                Severity.CRITICAL,
                "Reads credentials and contacts an exfiltration-style endpoint (possible credential theft)",
            )
        )
    return extra
