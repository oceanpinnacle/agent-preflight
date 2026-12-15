import json
import re
from pathlib import Path

from agent_preflight import __version__

ROOT = Path(__file__).resolve().parents[1]


def test_versions_agree():
    pyproject = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert pyproject.group(1) == __version__ == plugin["version"]


def test_release_has_a_changelog_entry():
    if ".dev" in __version__:
        return
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert re.search(rf"^## \[{re.escape(__version__)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", changelog, re.M)
