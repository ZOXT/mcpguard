"""FastAPI interface for MCPGuard."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from mcpguard.graph import run_scan
from mcpguard.models import ScanOptions
from mcpguard.probe import ProbeSafetyError, enforce_target_policy

app = FastAPI(title="MCPGuard", version="0.1.0")


class ScanRequest(BaseModel):
    target: str = Field(min_length=1)
    options: ScanOptions = Field(default_factory=ScanOptions)


@app.get("/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok"}


@app.post("/scan")
async def scan_endpoint(req: ScanRequest) -> dict[str, Any]:
    """Scan an MCP server and return the JSON report."""
    try:
        enforce_target_policy(req.target, i_own_this=req.options.i_own_this)
    except ProbeSafetyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        report = await run_scan(req.target, req.options)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Scan failed: {exc}") from exc
    return report.model_dump(mode="json")
