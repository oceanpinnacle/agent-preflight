import pytest


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch, tmp_path_factory):
    """Never read or write the real ~/.agent-preflight from tests."""
    monkeypatch.setenv("AGENT_PREFLIGHT_HOME", str(tmp_path_factory.mktemp("preflight-home")))


@pytest.fixture(autouse=True)
def _no_downloads(monkeypatch, request):
    """Tests never read real repositories; those about reading fake the network."""
    if "real_peek" not in request.fixturenames:
        from agent_preflight import hook
        from agent_preflight.models import Report
        from agent_preflight.peek import Peek

        monkeypatch.setattr(hook, "timed_peek", lambda target, seconds, use_api=True: Peek(Report(target="x")))


@pytest.fixture
def real_peek():
    """Ask for this to use the real ``timed_peek``."""
