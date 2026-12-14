import os

import pytest

from agent_preflight.commands import find_install_targets, split_commands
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
