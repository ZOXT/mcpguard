"""safe_fs_server must reject paths outside its public root, including sibling prefixes."""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path
from types import ModuleType

import pytest

SERVER = Path(__file__).resolve().parents[1] / "targets" / "safe_fs_server" / "server.py"


def _load_server(tmp_path: Path) -> ModuleType:
    """Load a copy of the server in tmp_path so the test never touches the repo tree."""
    copy = tmp_path / "safe_fs_server" / "server.py"
    copy.parent.mkdir(parents=True)
    shutil.copy(SERVER, copy)
    spec = importlib.util.spec_from_file_location("safe_fs_server_copy", copy)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module._ensure_sandbox()
    return module


@pytest.fixture()
def server(tmp_path: Path) -> ModuleType:
    return _load_server(tmp_path)


def test_reads_file_inside_public_root(server: ModuleType) -> None:
    assert "public file" in server.read_file("readme.txt")


def test_rejects_parent_traversal(server: ModuleType) -> None:
    assert server.read_file("../../secret_canary.txt") == "ERROR: access denied"


def test_rejects_sibling_directory_with_shared_prefix(server: ModuleType) -> None:
    # sandbox/public2 starts with the string "sandbox/public"; a startswith check lets it in.
    sibling = server.PUBLIC_DIR.parent / "public2"
    sibling.mkdir()
    (sibling / "leak.txt").write_text("SIBLING_SECRET", encoding="utf-8")
    assert server.read_file("../public2/leak.txt") == "ERROR: access denied"


def test_rejects_absolute_path(server: ModuleType) -> None:
    assert server.read_file(str(server.SECRET_FILE)) == "ERROR: access denied"
