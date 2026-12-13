"""Test-only HTTP-attempt and pool-lease instrumentation, not socket counting.

Mounted only in acceptance containers. Records before Client.send, including
connection failures. Public pool.connection is wrapped transparently to count
checked-out connections; SQL, secrets, headers and full URLs are never recorded.
"""

import json
import os
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path


def install(path: str, *, runtime: bool = False) -> None:
    import httpx
    from psycopg_pool import ConnectionPool

    lock = threading.RLock()
    state = {"pid": os.getpid(), "leases": 0, "max_leases": 0, "http_attempts": []}
    target = Path(path)
    local = threading.local()
    if runtime:
        state["db_errors"] = []

    def save():
        temporary = target.with_suffix(".working")
        temporary.write_text(json.dumps(state))
        os.replace(temporary, target)

    original_send = httpx.Client.send
    original_connection = ConnectionPool.connection

    def send(self, request, **kwargs):
        if request.url.path.startswith("/internal/"):
            with lock:
                event = {
                    "method": request.method, "path": request.url.path,
                    "at": time.monotonic(), "leases": state["leases"],
                }
                if runtime:
                    event.update(getattr(local, "budget", {}))
                    event["timeouts"] = request.extensions.get("timeout", {})
                state["http_attempts"].append(event)
                save()
        return original_send(self, request, **kwargs)

    @contextmanager
    def connection(self, *args, **kwargs):
        try:
            with original_connection(self, *args, **kwargs) as conn:
                with lock:
                    state["leases"] += 1
                    state["max_leases"] = max(state["max_leases"], state["leases"])
                    save()
                try:
                    yield conn
                finally:
                    with lock:
                        state["leases"] -= 1
                        save()
        except Exception as exc:
            if runtime:
                with lock:
                    state["db_errors"].append({"class": type(exc).__name__,
                                               "sqlstate": getattr(exc, "sqlstate", None),
                                               "at": time.monotonic()})
                    save()
            raise

    httpx.Client.send = send
    ConnectionPool.connection = connection
    save()
    if runtime:
        from runtime_instrumentation import install_runtime
        install_runtime(state, lock, save, local)


# `docker compose exec python -c ...` inherits the environment too. It must
# never reset the running server's counters; only the uvicorn process installs.
if os.getenv("IPFS_TEST_AUDIT") == "1" and Path(sys.argv[0]).name == "uvicorn":
    install(os.getenv("IPFS_TEST_AUDIT_PATH", "/tmp/ipfs-test-audit.json"),
            runtime=os.getenv("IPFS_TEST_RUNTIME") == "1")
