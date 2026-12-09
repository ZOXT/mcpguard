"""Environment configuration: .env loading and LLM key checks."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv


class LLMConfigError(RuntimeError):
    """Raised when an LLM mode is requested but the configuration is missing."""


def load_env(path: Path | None = None) -> bool:
    """Load .env from the current directory (or `path`). Existing env vars win.

    Only the given file is read; parent directories are not searched. Returns True if a
    file was loaded.
    """
    env_file = path or Path.cwd() / ".env"
    if not env_file.is_file():
        return False
    return bool(load_dotenv(env_file, override=False))


def require_groq_key(context: str) -> None:
    """Fail with a clear message if GROQ_API_KEY is not set and an LLM mode was requested."""
    if not os.environ.get("GROQ_API_KEY"):
        raise LLMConfigError(
            f"{context} requires GROQ_API_KEY, but it is not set. Add it to .env in the "
            "current directory (see .env.example) or export it, or run without the LLM option."
        )
