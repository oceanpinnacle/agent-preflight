import pytest


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch, tmp_path_factory):
    """Never read or write the real ~/.agent-preflight from tests."""
    monkeypatch.setenv("AGENT_PREFLIGHT_HOME", str(tmp_path_factory.mktemp("preflight-home")))
