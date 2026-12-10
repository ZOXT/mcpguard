"""Run a stdio MCP target inside a locked-down Docker container (scan --isolate).

The target runs with:
- a per-scan Docker network created with --internal (no route to the host or internet);
  the only other container on it is the SSRF canary, so the canary is the only thing the
  target can reach;
- a read-only root filesystem, a small writable tmpfs at /tmp;
- CPU, memory, and process limits; all capabilities dropped; no-new-privileges;
  an unprivileged user (nobody);
- the working directory mounted read-only at /work, with .env files masked (empty).

If Docker is not available, isolation fails with IsolationError. It never falls back to
running the target on the host.

Coverage limits: only stdio targets launched as a command; the image must contain the
target's dependencies (the default image has Python 3.11 and the `mcp` package only, use
--isolate-image for anything else); script paths must be under the working directory.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import time
import uuid
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any

DEFAULT_IMAGE = "mcpguard-isolate:py3.11-mcp1.30.0"
MCP_VERSION = "1.30.0"  # matches uv.lock
CANARY_PORT = 8080
# Minimal canary HTTP server run inside the canary container: logs each request path to
# stdout (read back with `docker logs`) and answers 200, like the host-side canary.
CANARY_SCRIPT = (
    "import http.server as h\n"
    "class H(h.BaseHTTPRequestHandler):\n"
    "    def do_GET(self):\n"
    "        print('HIT', self.path, flush=True)\n"
    "        self.send_response(200); self.end_headers(); self.wfile.write(b'canary-ok')\n"
    "    def log_message(self, *a):\n"
    "        pass\n"
    "print('Serving HTTP', flush=True)\n"
    "h.HTTPServer(('0.0.0.0', PORT), H).serve_forever()\n"
)
DOCKERFILE = f"""FROM python:3.11-slim
RUN pip install --no-cache-dir "mcp=={MCP_VERSION}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
"""

# Resource limits for the target container.
LIMITS = {"cpus": "1", "memory": "256m", "pids": "128", "tmpfs_size": "64m"}

# Maps a stdio target string to the argv that should be launched instead. Set by
# IsolationSession for the duration of a scan; read by connect._open_session.
STDIO_ARGV_OVERRIDE: ContextVar[dict[str, list[str]] | None] = ContextVar(
    "mcpguard_stdio_argv_override", default=None
)
# Factory for the SSRF canary. None means the in-process host canary (probe.CanaryServer).
CANARY_FACTORY: ContextVar[Any] = ContextVar("mcpguard_canary_factory", default=None)


class IsolationError(RuntimeError):
    """Isolation was requested but cannot be provided."""


def _docker(
    *args: str, check: bool = True, timeout: float = 120
) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("docker")
    if not exe:
        raise IsolationError("--isolate requires Docker, but the docker CLI is not on PATH.")
    proc = subprocess.run(
        [exe, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise IsolationError(f"docker {' '.join(args[:2])} failed: {proc.stderr.strip()[:500]}")
    return proc


def require_docker() -> None:
    try:
        proc = _docker("info", "--format", "{{.OSType}}", check=False, timeout=30)
    except subprocess.TimeoutExpired as exc:
        raise IsolationError("--isolate requires Docker, but `docker info` timed out.") from exc
    if proc.returncode != 0:
        raise IsolationError(
            "--isolate requires a running Docker daemon, but `docker info` failed: "
            f"{proc.stderr.strip()[:300]}. Refusing to run the target unisolated."
        )
    if proc.stdout.strip() != "linux":
        raise IsolationError("--isolate needs Linux containers (Docker Desktop: Linux mode).")


def ensure_image(image: str) -> None:
    """Build the default image if missing. Custom images must already exist."""
    if _docker("image", "inspect", image, check=False).returncode == 0:
        return
    if image != DEFAULT_IMAGE:
        raise IsolationError(f"isolation image {image!r} not found locally; build it first.")
    exe = shutil.which("docker")
    assert exe
    proc = subprocess.run(
        [exe, "build", "-t", image, "-"],
        input=DOCKERFILE,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=900,
        check=False,
    )
    if proc.returncode != 0:
        raise IsolationError(f"building isolation image failed: {proc.stderr.strip()[-500:]}")


def _to_container_path(arg: str, workdir: Path) -> str:
    """Rewrite a host path under workdir to /work/...; leave other args unchanged."""
    looks_like_path = (
        arg.endswith(".py") or "/" in arg or "\\" in arg or PureWindowsPath(arg).drive != ""
    )
    if not looks_like_path or arg.startswith("-"):
        return arg
    p = Path(arg)
    full = p if p.is_absolute() else (workdir / p)
    try:
        rel = full.resolve().relative_to(workdir.resolve())
    except ValueError as exc:
        if p.is_absolute() or full.exists():
            raise IsolationError(
                f"--isolate: path {arg!r} is outside the working directory {workdir}; "
                "only files under it are mounted into the container."
            ) from exc
        return arg
    return "/work/" + rel.as_posix()


def container_command(target: str, workdir: Path) -> list[str]:
    """Translate a host stdio command into the command run inside the container."""
    parts = shlex.split(target, posix=False)
    if not parts:
        raise IsolationError("--isolate: empty target command")
    exe = Path(parts[0].strip('"')).name.lower()
    if exe in {"python", "python3", "python.exe", "py"}:
        parts[0] = "python"
    elif exe in {"uv"}:
        raise IsolationError("--isolate: run the server with `python <script>`, not uv")
    return [parts[0]] + [_to_container_path(a.strip('"'), workdir) for a in parts[1:]]


@dataclass
class DockerCanary:
    """SSRF canary running as a container on the isolation network."""

    network: str
    image: str
    name: str = field(default_factory=lambda: f"mcpguard-canary-{uuid.uuid4().hex[:8]}")
    token: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    port: int = CANARY_PORT

    def url(self) -> str:
        return f"http://{self.name}:{self.port}/canary-{self.token}"

    def start(self) -> None:
        _docker(
            "run", "-d", "--rm", "--name", self.name, "--network", self.network,
            "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "65534:65534", "--memory", "64m", "--cpus", "0.5",
            self.image, "python", "-u", "-c", CANARY_SCRIPT.replace("PORT", str(self.port)),
        )  # fmt: skip
        # Wait until the server is listening (it logs "Serving HTTP ...").
        for _ in range(50):
            logs = _docker("logs", self.name, check=False)
            if "Serving HTTP" in (logs.stdout + logs.stderr):
                return
            time.sleep(0.1)

    def was_hit(self, token: str | None = None) -> bool:
        logs = _docker("logs", self.name, check=False)
        return f"HIT /canary-{token or self.token}" in (logs.stdout + logs.stderr)

    def stop(self) -> None:
        _docker("rm", "-f", self.name, check=False)


class IsolationSession:
    """Context manager: network + canary + argv override for one scan."""

    def __init__(self, target: str, image: str = DEFAULT_IMAGE, workdir: Path | None = None):
        self.target = target
        self.image = image
        self.workdir = (workdir or Path.cwd()).resolve()
        self.network = f"mcpguard-iso-{uuid.uuid4().hex[:8]}"
        self._tokens: list[Any] = []
        self._canaries: list[DockerCanary] = []

    def target_argv(self) -> list[str]:
        exe = shutil.which("docker") or "docker"
        return [
            exe, "run", "-i", "--rm",
            "--network", self.network,
            "--read-only",
            "--tmpfs", f"/tmp:rw,noexec,nosuid,size={LIMITS['tmpfs_size']}",
            "--cpus", LIMITS["cpus"], "--memory", LIMITS["memory"],
            "--pids-limit", LIMITS["pids"],
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "-e", "HOME=/tmp",
            "-v", f"{self.workdir}:/work:ro", "-w", "/work",
            *self._secret_masks(),
            self.image,
            *container_command(self.target, self.workdir),
        ]  # fmt: skip

    def _secret_masks(self) -> list[str]:
        """Mount /dev/null over .env files so the target cannot read local secrets."""
        args: list[str] = []
        for f in sorted(self.workdir.glob(".env*")):
            if f.is_file() and f.name != ".env.example":
                args += ["-v", f"/dev/null:/work/{f.name}:ro"]
        return args

    def _canary(self) -> DockerCanary:
        c = DockerCanary(network=self.network, image=self.image)
        self._canaries.append(c)
        return c

    def __enter__(self) -> IsolationSession:
        require_docker()
        ensure_image(self.image)
        argv = self.target_argv()  # validates paths before creating anything
        _docker("network", "create", "--internal", self.network)
        self._tokens.append(STDIO_ARGV_OVERRIDE.set({self.target: argv}))
        self._tokens.append(CANARY_FACTORY.set(self._canary))
        return self

    def __exit__(self, *exc: object) -> None:
        for token in reversed(self._tokens):
            token.var.reset(token)
        for c in self._canaries:
            c.stop()
        # Containers run with --rm; remove the network once they are gone.
        for _ in range(20):
            if _docker("network", "rm", self.network, check=False).returncode == 0:
                break
            time.sleep(0.25)


def isolation_description(image: str = DEFAULT_IMAGE) -> dict[str, str]:
    """Settings recorded in scan metadata."""
    return {
        "image": image,
        "network": "per-scan --internal network; only the SSRF canary container is reachable",
        "filesystem": f"read-only root, tmpfs /tmp ({LIMITS['tmpfs_size']}), cwd mounted ro",
        "limits": f"cpus={LIMITS['cpus']} memory={LIMITS['memory']} pids={LIMITS['pids']}",
        "privileges": "cap-drop ALL, no-new-privileges, user 65534",
    }
