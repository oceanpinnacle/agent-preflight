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


def test_plugin_cli_launcher_runs_from_the_plugin_directory():
    import subprocess
    import sys
    from pathlib import Path

    launcher = Path(__file__).resolve().parents[1] / "scripts" / "cli.py"
    result = subprocess.run([sys.executable, "-I", str(launcher), "--version"], capture_output=True, text=True)
    assert result.returncode == 0
    assert result.stdout.startswith("agent-preflight ")
