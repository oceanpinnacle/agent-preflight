import os

import pytest

from agent_preflight.commands import POWERSHELL, find_install_targets, split_commands
from agent_preflight.github import RepoRef

CWD = os.path.normpath("/work")


def repos(command: str, cwd: str | None = None):
    return [(t.repo.full_name, t.kind) for t in find_install_targets(command, cwd)]


def test_split_commands_handles_operators_and_prefixes():
    argv = split_commands("cd x && FOO=1 sudo git clone a/b; echo hi | grep h")
    assert argv == [["cd", "x"], ["git", "clone", "a/b"], ["echo", "hi"], ["grep", "h"]]


@pytest.mark.parametrize(
    "command,expected",
    [
        ("git clone https://github.com/acme/tool", "acme/tool"),
        ("git clone https://github.com/acme/tool.git", "acme/tool"),
        ("git clone --depth 1 -b main git@github.com:acme/tool.git", "acme/tool"),
        ("git clone --depth=1 https://github.com/acme/tool mydir", "acme/tool"),
        ("git -C /tmp clone https://github.com/acme/tool", "acme/tool"),
        ("gh repo clone acme/tool", "acme/tool"),
        ("git.exe clone https://github.com/acme/tool", "acme/tool"),
    ],
)
def test_git_clone_variants(command, expected):
    assert repos(command) == [(expected, "git-clone")]


def test_git_clone_destination_default_and_explicit():
    (t,) = find_install_targets("git clone https://github.com/acme/tool", CWD)
    assert t.destination == os.path.join(CWD, "tool")
    (t,) = find_install_targets("git clone https://github.com/acme/tool vendor/x", CWD)
    assert t.destination == os.path.normpath(os.path.join(CWD, "vendor/x"))


def test_git_clone_follows_cd():
    (t,) = find_install_targets("cd sub && git clone https://github.com/acme/tool", CWD)
    assert t.destination == os.path.join(CWD, "sub", "tool")


def test_git_clone_without_cwd_has_no_destination():
    (t,) = find_install_targets("git clone https://github.com/acme/tool")
    assert t.destination is None


@pytest.mark.parametrize(
    "command",
    [
        "npx skills add acme/tool",
        "npx skills@latest add https://github.com/acme/tool --skill x",
        "npx -y skills add acme/tool",
        "pnpm dlx skills add acme/tool",
        "bunx skills add acme/tool",
    ],
)
def test_skills_add(command):
    assert repos(command) == [("acme/tool", "skills-add")]


def test_claude_plugin_marketplace_add():
    assert repos("claude plugin marketplace add acme/tool") == [("acme/tool", "plugin-marketplace")]


@pytest.mark.parametrize(
    "command",
    [
        "pip install git+https://github.com/acme/tool.git@v1",
        "uv pip install git+https://github.com/acme/tool",
        "uvx --from git+https://github.com/acme/tool tool",
        "npm install acme/tool",
        "npm i github:acme/tool#main",
        "yarn add https://github.com/acme/tool",
    ],
)
def test_package_installs_from_github(command):
    assert repos(command) == [("acme/tool", "package")]


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "git clone https://gitlab.com/acme/tool",
        "npm install @scope/pkg",
        "npm install lodash",
        "pip install requests",
        "echo git clone",
        "ls -la",
    ],
)
def test_non_targets(command):
    assert repos(command) == []


def test_duplicates_collapsed_and_multiple_kept():
    command = "git clone https://github.com/a/one && git clone https://github.com/a/one && npx skills add b/two"
    assert repos(command) == [("a/one", "git-clone"), ("b/two", "skills-add")]


def test_unbalanced_quotes_do_not_crash():
    assert repos("git clone 'https://github.com/acme/tool") == [("acme/tool", "git-clone")]


def test_repo_ref_type():
    (t,) = find_install_targets("gh repo clone acme/tool")
    assert t.repo == RepoRef("acme", "tool")


# --- PowerShell ---------------------------------------------------------------


def test_powershell_keeps_backslashes_in_paths():
    command = r'git clone https://github.com/a/b C:\work\b'
    assert split_commands(command, POWERSHELL)[0][-1] == r"C:\work\b"
    assert split_commands(r'cd "C:\my work"', POWERSHELL)[0][-1] == r"C:\my work"
    # In a POSIX shell an unquoted backslash is an escape character.
    assert split_commands(command)[0][-1] == "C:workb"


def test_powershell_call_operator_and_windows_program_path():
    command = r'& "C:\Program Files\Git\cmd\git.exe" clone https://github.com/a/b'
    found = find_install_targets(command, CWD, POWERSHELL)
    assert [(t.repo.full_name, t.kind) for t in found] == [("a/b", "git-clone")]


@pytest.mark.parametrize(
    "prefix",
    ["Set-Location -Path sub", "Set-Location sub", "sl sub", "cd sub", "Push-Location -LiteralPath sub", "pushd sub"],
)
def test_powershell_directory_changes_are_followed(prefix):
    found = find_install_targets(f"{prefix}; git clone https://github.com/a/b", CWD, POWERSHELL)
    assert found[0].destination == os.path.join(CWD, "sub", "b")


@pytest.mark.parametrize(
    "source, ref, subpath, skills",
    [
        ("acme/tool", None, None, ()),
        ("github:acme/tool", None, None, ()),
        ("acme/tool@pdf", None, None, ("pdf",)),
        ("acme/tool@v1.2.3", "v1.2.3", None, ()),
        ("acme/tool/skills/pdf", None, "skills/pdf", ()),
        ("acme/tool#dev", "dev", None, ()),
        ("acme/tool#dev@pdf", "dev", None, ("pdf",)),
        ("https://github.com/acme/tool/tree/main/skills/pdf", "main", "skills/pdf", ()),
        ("git@github.com:acme/tool.git", None, None, ()),
        ("acme/tool --skill a b --agent claude-code -y", None, None, ("a", "b")),
        ("--skill a acme/tool", None, None, ("a",)),
        ("-a claude-code acme/tool --skill=a", None, None, ("a",)),
    ],
)
def test_every_skills_source_format_is_recognized(source, ref, subpath, skills):
    (t,) = find_install_targets(f"npx -y skills add {source}")
    assert (t.repo.full_name, t.ref, t.subpath, t.skills) == ("acme/tool", ref, subpath, skills)


@pytest.mark.parametrize("source", ["./my/skill", "https://gitlab.com/acme/tool", "../x", "", "--list"])
def test_other_skills_sources_are_left_alone(source):
    assert find_install_targets(f"npx skills add {source}") == []


def test_branch_of_a_clone():
    (t,) = find_install_targets("git clone -b dev https://github.com/acme/tool x", "/w")
    assert t.ref == "dev" and t.destination.endswith("x")


@pytest.mark.parametrize(
    "command, ref",
    [
        ("npx -y github:acme/tool", None),
        ("npx github:acme/tool#dev setup", "dev"),
        ("npm install acme/tool#v2", "v2"),
        ("pip install git+https://github.com/acme/tool.git@dev", "dev"),
        ("pip install git+https://github.com/acme/tool@v1#egg=tool", "v1"),
        ("pip install git+https://github.com/acme/tool.git", None),
        ("pip install git+ssh://git@github.com/acme/tool.git", None),
    ],
)
def test_package_from_github_and_its_branch(command, ref):
    (t,) = find_install_targets(command)
    assert (t.repo.full_name, t.kind, t.ref) == ("acme/tool", "package", ref)


@pytest.mark.parametrize(
    "arguments, ref, subpath, skills",
    [
        ("install acme/tool", None, None, ()),
        ("add acme/tool pdf@v1.2 --agent claude-code --scope user", "v1.2", None, ("pdf",)),
        ("install --scope=user acme/tool skills/x/pdf --pin abc123", "abc123", "skills/x/pdf", ()),
    ],
)
def test_gh_skill_install(arguments, ref, subpath, skills):
    (t,) = find_install_targets(f"gh skill {arguments}")
    assert (t.repo.full_name, t.kind, t.ref, t.subpath, t.skills) == ("acme/tool", "skills-add", ref, subpath, skills)


@pytest.mark.parametrize("command", ["gh skill install ./x --from-local", "gh skill install", "gh skill list", "npx cowsay"])
def test_commands_that_install_nothing_from_github(command):
    assert find_install_targets(command) == []
