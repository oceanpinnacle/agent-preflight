import pytest

from agent_preflight import __version__
from agent_preflight.cli import EXIT_USAGE, main


def test_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help():
    assert main([]) == EXIT_USAGE
