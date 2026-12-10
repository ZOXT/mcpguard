""".env loading and clear errors when an LLM mode is requested without a key.

Every test runs in an empty temp directory so the repo's real .env is never loaded.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcpguard.cli import app
from mcpguard.config import LLMConfigError, load_env, require_groq_key


@pytest.fixture(autouse=True)
def _isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    for key in ("GROQ_API_KEY", "MCPGUARD_TEST_VAR"):
        monkeypatch.delenv(key, raising=False)


def test_load_env_reads_cwd_file_and_existing_vars_win(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text("MCPGUARD_TEST_VAR=from_file\n", encoding="utf-8")
    assert load_env() is True
    assert os.environ["MCPGUARD_TEST_VAR"] == "from_file"
    monkeypatch.setenv("MCPGUARD_TEST_VAR", "from_shell")
    load_env()
    assert os.environ["MCPGUARD_TEST_VAR"] == "from_shell"


def test_load_env_without_file_is_a_noop() -> None:
    assert load_env() is False


def test_require_groq_key_message() -> None:
    with pytest.raises(LLMConfigError, match="requires GROQ_API_KEY"):
        require_groq_key("unit test")


def test_scan_llm_without_key_fails_clearly() -> None:
    result = CliRunner().invoke(app, ["scan", "python server.py", "--llm"])
    assert result.exit_code == 2
    assert "requires GROQ_API_KEY" in result.output


def test_eval_llm_without_key_fails_clearly() -> None:
    from mcpguard.eval.run_experiments import main

    with pytest.raises(SystemExit, match="requires GROQ_API_KEY"):
        main(["--llm"])


def test_model_warning_listed_unlisted_and_unreachable() -> None:
    from mcpguard.config import model_warning

    assert model_warning("openai/gpt-oss-20b", fetch=lambda: ["openai/gpt-oss-20b"]) is None
    w = model_warning("llama-3.3-70b-versatile", fetch=lambda: ["openai/gpt-oss-20b"])
    assert w and "not in the Groq models list" in w

    def offline() -> list[str]:
        raise OSError("no network")

    w2 = model_warning("openai/gpt-oss-20b", fetch=offline)
    assert w2 and "could not verify" in w2
