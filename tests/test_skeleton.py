from importlib.metadata import version

from typer.testing import CliRunner

from yasa_agent import __version__
from yasa_agent.cli import app


def test_package_and_help() -> None:
    assert version("yasa-agent") == __version__
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "doctor" in result.output
    assert "audit" in result.output
