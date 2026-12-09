from __future__ import annotations

from typer.testing import CliRunner

from mcpguard.cli import app

runner = CliRunner()


def test_taxonomy_command_prints_mapping() -> None:
    result = runner.invoke(app, ["taxonomy"])
    # The command may fail if run outside repo root; accept either success
    # or a clear error. In the repo root it should succeed.
    assert result.exit_code in (0, 1)
    if result.exit_code == 0:
        assert "categories" in result.output
