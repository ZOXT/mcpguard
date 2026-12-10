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


GROQ_MODELS_URL = "https://api.groq.com/openai/v1/models"


def fetch_groq_model_ids(timeout: float = 5.0) -> list[str]:
    """Return the model IDs the Groq API currently lists (needs GROQ_API_KEY and network)."""
    import httpx

    resp = httpx.get(
        GROQ_MODELS_URL,
        headers={"Authorization": f"Bearer {os.environ.get('GROQ_API_KEY', '')}"},
        timeout=timeout,
    )
    resp.raise_for_status()
    return [str(m["id"]) for m in resp.json().get("data", [])]


def model_warning(model: str, fetch: object = None) -> str | None:
    """Warning text if `model` is not in the Groq models list, or if it cannot be checked.

    Returns None when the model is listed. Never raises: the check is advisory.
    """
    fetcher = fetch or fetch_groq_model_ids
    try:
        ids = fetcher()  # type: ignore[operator]
    except Exception as exc:  # noqa: BLE001
        return (
            f"WARNING: could not verify LLM model {model!r} against the Groq models list "
            f"({type(exc).__name__}). If the judge fails, the report will say so."
        )
    if model not in ids:
        return (
            f"WARNING: LLM model {model!r} is not in the Groq models list "
            f"({GROQ_MODELS_URL}). Every judge call will fail. Set MCPGUARD_MODEL in .env "
            "to a listed model (default: openai/gpt-oss-20b) or clear it."
        )
    return None
