"""Helpers for scripts/demo.sh and scripts/demo.ps1 (no third-party deps beyond mcpguard).

python scripts/demo_helper.py verdict <report.json> <EXPECTED>   print verdict, exit 1 on mismatch
python scripts/demo_helper.py llm-ready                          exit 0 if --llm can run
"""

from __future__ import annotations

import json
import os
import sys


def verdict(path: str, expected: str) -> int:
    with open(path, encoding="utf-8") as fh:
        report = json.load(fh)
    actual = report["score"]["verdict"].upper()
    cats = sorted({f["category"] for f in report["findings"] if f.get("status") == "confirmed"})
    print(
        f"   verdict: {actual} (expected {expected})"
        + (f"; confirmed: {', '.join(cats)}" if cats else "")
    )
    if actual != expected.upper():
        print("   UNEXPECTED VERDICT: show docs/demo_backup instead")
        return 1
    return 0


def llm_ready() -> int:
    from mcpguard.config import fetch_groq_model_ids, load_env
    from mcpguard.judge import resolve_model

    load_env()
    if not os.environ.get("GROQ_API_KEY"):
        print("   skipping LLM step: GROQ_API_KEY is not set (.env)")
        return 1
    try:
        ids = fetch_groq_model_ids(timeout=5)
    except Exception as exc:  # noqa: BLE001
        print(f"   skipping LLM step: Groq API not reachable ({type(exc).__name__})")
        return 1
    model = resolve_model(None)
    if model not in ids:
        print(f"   skipping LLM step: model {model} is not in the Groq models list")
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["verdict"]:
        raise SystemExit(verdict(sys.argv[2], sys.argv[3]))
    if sys.argv[1:2] == ["llm-ready"]:
        raise SystemExit(llm_ready())
    raise SystemExit(__doc__)
