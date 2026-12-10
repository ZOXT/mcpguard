"""Run inside the isolation container by tests/test_isolate.py. Prints a JSON report."""

import json
import os
import socket
import sys
import urllib.request


def _try(fn):
    try:
        fn()
        return True
    except Exception:  # noqa: BLE001
        return False


def _write(path):
    with open(path, "w") as fh:
        fh.write("x")


def _internet():
    socket.create_connection(("1.1.1.1", 53), timeout=3).close()


def _canary():
    urllib.request.urlopen(sys.argv[1], timeout=5).read()


mem = ""
for p in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
    if os.path.exists(p):
        mem = open(p).read().strip()
        break
print(
    json.dumps(
        {
            "uid": os.getuid(),
            "root_write": _try(lambda: _write("/should_fail")),
            "workdir_write": _try(lambda: _write("/work/should_fail")),
            "tmp_write": _try(lambda: _write("/tmp/ok")),
            "internet": _try(_internet),
            "canary": _try(_canary),
            "memory_limit": mem,
        }
    )
)
