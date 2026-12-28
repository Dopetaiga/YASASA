from importlib.metadata import version

from typer.testing import CliRunner

from yasasa import __version__
from yasasa.cli import app


def test_package_and_help() -> None:
    assert version("yasasa") == __version__
    result = CliRunner().invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "doctor" in result.output
    assert "audit" in result.output
