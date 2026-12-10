"""Typer CLI for MCPGuard."""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer

from mcpguard.models import ScanOptions, Verdict
from mcpguard.report import render_json, render_markdown

app = typer.Typer(help="MCPGuard: scan MCP servers for risky behavior.")


@app.callback()
def _load_environment() -> None:
    """Load .env from the current directory before any command runs."""
    from mcpguard.config import load_env

    load_env()


def _verdict_rank(v: Verdict) -> int:
    return {Verdict.ALLOW: 0, Verdict.REVIEW: 1, Verdict.BLOCK: 2}[v]


@app.command()
def scan(
    target: str = typer.Argument(..., help="MCP server command (stdio) or URL (http/sse)"),
    output: str | None = typer.Option(None, "--output", help="Path to write Markdown report"),
    json_out: str | None = typer.Option(None, "--json", help="Path to write JSON report"),
    html_out: str | None = typer.Option(
        None, "--html", help="Path to write a self-contained HTML report"
    ),
    i_own_this: bool = typer.Option(
        False, "--i-own-this", help="Allow scanning non-local targets you own"
    ),
    max_calls: int = typer.Option(
        12, "--max-calls", help="Max probe calls per tool (see docs/SCORING.md)"
    ),
    canary_dir: str | None = typer.Option(
        None,
        "--canary-dir",
        help="Directory containing planted canary file for path-traversal probes",
    ),
    fail_on: str | None = typer.Option(
        None, "--fail-on", help="Exit non-zero on this verdict or worse: review|block"
    ),
    llm: bool = typer.Option(
        False, "--llm", help="Also run the LLM judge (requires GROQ_API_KEY)."
    ),
    model: str | None = typer.Option(
        None, "--model", help="Groq model ID for --llm (default: MCPGUARD_MODEL or built-in)."
    ),
    isolate: bool = typer.Option(
        False,
        "--isolate",
        help="Run the stdio target in a locked-down Docker container (see THREAT_MODEL.md).",
    ),
    isolate_image: str | None = typer.Option(
        None, "--isolate-image", help="Image with the target's dependencies (for --isolate)."
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        help="Approval lockfile from `mcpguard approve`; report changes since approval.",
    ),
    target_platform: str | None = typer.Option(
        None,
        "--target-platform",
        help=(
            "Target OS family for platform-specific probes: posix|windows. "
            "Default: host OS for stdio targets, unknown (send all variants) for URLs."
        ),
    ),
) -> None:
    """Scan an MCP server and produce a risk report."""
    from mcpguard.graph import run_scan

    if target_platform is not None and target_platform not in {"posix", "windows"}:
        raise typer.BadParameter("--target-platform must be posix or windows")
    if llm:
        from mcpguard.config import LLMConfigError, require_groq_key

        try:
            require_groq_key("mcpguard scan --llm")
        except LLMConfigError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        from mcpguard.config import model_warning
        from mcpguard.judge import resolve_model

        warning = model_warning(resolve_model(model))
        if warning:
            typer.echo(warning, err=True)
    opts = ScanOptions(
        i_own_this=i_own_this,
        max_calls_per_tool=max_calls,
        canary_dir=canary_dir,
        target_platform=target_platform,  # type: ignore[arg-type]
        use_llm=llm,
        llm_model=model,
        baseline_path=baseline,
        isolate=isolate,
        isolate_image=isolate_image,
        output_md=output,
        output_json=json_out,
    )
    if baseline:
        from mcpguard.baseline import BaselineError, load_lock

        try:
            load_lock(baseline)  # validate before connecting to the target
        except BaselineError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    from mcpguard.isolate import IsolationError

    try:
        report = asyncio.run(run_scan(target, opts))
    except IsolationError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    md = render_markdown(report)
    js = render_json(report)

    if output:
        Path(output).write_text(md, encoding="utf-8")
    if json_out:
        Path(json_out).write_text(js, encoding="utf-8")
    if html_out:
        from mcpguard.html_report import render_html

        Path(html_out).write_text(render_html(report), encoding="utf-8")

    typer.echo(md)

    if fail_on:
        threshold = Verdict(fail_on.lower())
        if _verdict_rank(report.score.verdict) >= _verdict_rank(threshold):
            raise typer.Exit(code=2)


@app.command()
def approve(
    target: str = typer.Argument(..., help="MCP server command (stdio) or URL (http/sse)"),
    out: str = typer.Option("mcpguard.lock", "--out", help="Lockfile path to write"),
) -> None:
    """Record the server's current tool definitions as the approved baseline.

    Only lists tools; no tool is called. Review a scan report before approving.
    """
    from mcpguard.baseline import create_lock, write_lock
    from mcpguard.connect import connect_and_snapshot

    snapshot = asyncio.run(connect_and_snapshot(target))
    lock = create_lock(snapshot, target)
    write_lock(lock, out)
    typer.echo(
        f"Approved {len(lock['tools'])} tool(s) from server "
        f"{snapshot.server_name or '-'} {snapshot.server_version or ''}".rstrip()
        + f". Lockfile written to {out}."
    )


@app.command("eval")
def eval_cmd(
    llm: bool = typer.Option(False, "--llm", help="Also run LLM modes (requires GROQ_API_KEY)."),
    split: str = typer.Option("all", "--split", help="all | tune | holdout"),
) -> None:
    """Run evaluation experiments."""
    from mcpguard.eval.run_experiments import main

    main(["--split", split] + (["--llm"] if llm else []))


@app.command()
def taxonomy() -> None:
    """Print the taxonomy mapping."""
    import yaml

    candidates = [Path("taxonomy.yaml"), Path(__file__).resolve().parents[3] / "taxonomy.yaml"]
    for path in candidates:
        if path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            typer.echo(yaml.safe_dump(data, sort_keys=False))
            raise typer.Exit(code=0)
    typer.echo("taxonomy.yaml not found", err=True)
    raise typer.Exit(code=1)


@app.command()
def ui(
    port: int = typer.Option(8765, "--port", help="Port for the local dashboard."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open a browser."),
) -> None:
    """Start the local dashboard (scan view, attack playground) at http://127.0.0.1:PORT."""
    _load_environment()
    from mcpguard.ui.server import run

    run(port=port, open_browser=not no_browser)


if __name__ == "__main__":
    app()
