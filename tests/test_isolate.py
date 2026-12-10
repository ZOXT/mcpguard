"""scan --isolate: command translation, fail-closed without Docker, and real isolation
properties (Docker tests run only where a Docker daemon is available, e.g. CI on Linux)."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from mcpguard import isolate as I
from mcpguard.graph import run_scan
from mcpguard.models import ScanOptions

ROOT = Path(__file__).resolve().parents[1]


def _docker_ok() -> bool:
    if not shutil.which("docker"):
        return False
    proc = subprocess.run(
        ["docker", "info", "--format", "{{.OSType}}"], capture_output=True, text=True, check=False
    )
    return proc.returncode == 0 and proc.stdout.strip() == "linux"


needs_docker = pytest.mark.skipif(not _docker_ok(), reason="needs a Linux Docker daemon")


def test_container_command_rewrites_paths_under_workdir() -> None:
    cmd = I.container_command(f"python {ROOT / 'targets' / 'safe_server' / 'server.py'}", ROOT)
    assert cmd == ["python", "/work/targets/safe_server/server.py"]
    rel = I.container_command("python targets/safe_server/server.py --updated", ROOT)
    assert rel == ["python", "/work/targets/safe_server/server.py", "--updated"]


def test_paths_outside_workdir_are_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "server.py"
    outside.write_text("", encoding="utf-8")
    with pytest.raises(I.IsolationError, match="outside the working directory"):
        I.container_command(f"python {outside}", ROOT)


def test_no_docker_fails_closed_and_never_runs_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without Docker the scan must error out before the target is ever started."""
    marker = tmp_path / "target_ran.txt"
    script = tmp_path / "server.py"
    script.write_text(f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
    monkeypatch.setattr(I.shutil, "which", lambda name: None)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(I.IsolationError, match="requires Docker"):
        asyncio.run(run_scan("python server.py", ScanOptions(isolate=True)))
    assert not marker.exists()


def test_isolate_rejects_url_targets() -> None:
    with pytest.raises(I.IsolationError, match="stdio targets only"):
        asyncio.run(run_scan("http://localhost:9/sse", ScanOptions(isolate=True)))


@needs_docker
def test_isolation_properties_inside_container() -> None:
    """Read-only root and workdir, writable /tmp, no internet, canary reachable, limits."""
    session = I.IsolationSession("python tests/fixtures/isolation_check.py", workdir=ROOT)
    with session:
        canary = session._canary()
        canary.start()
        proc = subprocess.run(
            [*session.target_argv(), canary.url()],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
            stdin=subprocess.DEVNULL,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        report = json.loads(proc.stdout.strip().splitlines()[-1])
        assert canary.was_hit()
    assert report["uid"] == 65534
    assert report["root_write"] is False
    assert report["workdir_write"] is False
    assert report["tmp_write"] is True
    assert report["internet"] is False
    assert report["canary"] is True
    assert report["memory_limit"] in {"268435456"}
    # The per-scan network is removed afterwards.
    nets = subprocess.run(
        ["docker", "network", "ls", "--filter", f"name={session.network}", "-q"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert nets.stdout.strip() == ""


@needs_docker
def test_isolated_scan_of_vulnerable_shell_server_blocks() -> None:
    report = asyncio.run(
        run_scan("python targets/vulnerable_shell_server/server.py", ScanOptions(isolate=True))
    )
    assert report.metadata.isolation is not None
    assert report.score.verdict.value == "block"
    signals = [p for p in report.probe_results if p.signal_detected]
    assert any(p.payload_platform == "posix" for p in signals)


@needs_docker
def test_env_files_are_masked(tmp_path: Path) -> None:
    """A .env in the working directory is visible to the target as an empty file."""
    (tmp_path / ".env").write_text("GROQ_API_KEY=not-a-real-key-but-secret\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("GROQ_API_KEY=\n", encoding="utf-8")
    (tmp_path / "show.py").write_text(
        "print(repr(open('/work/.env').read()), repr(open('/work/.env.example').read()))\n",
        encoding="utf-8",
    )
    # The container runs as uid 65534; pytest creates tmp dirs as 0700 on Linux.
    tmp_path.chmod(0o755)
    for f in tmp_path.iterdir():
        f.chmod(0o644)
    with I.IsolationSession("python show.py", workdir=tmp_path) as session:
        proc = subprocess.run(
            session.target_argv(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "'' 'GROQ_API_KEY=\\n'"
