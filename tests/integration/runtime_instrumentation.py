"""Group 7-only observations and explicit pool reservation control.

Not included in production. The observer never executes SQL or requests a
connection unless a test explicitly commands `hold`; W1 issues no such command.
No supervisor, reconnection, SQL replay or private driver API is introduced.
"""

import json
import threading
import time
from pathlib import Path


def install_runtime(state, lock, save, local):
    from ipfs_node.storage import PostgresStore
    from ipfs_node.peer import PeerClient

    stores = []
    held = []
    stop = threading.Event()
    original_open = PostgresStore.open
    original_close = PostgresStore.close
    original_failed = PostgresStore._reconnect_failed
    original_request = PeerClient._request
    state.update(runtime_events=[], held=0, max_waiting=0)

    def snapshot(store, event=None):
        stats = store.get_stats()
        with lock:
            state["pool_id"] = id(store.pool)
            state["stats"] = stats
            state["max_waiting"] = max(state["max_waiting"], stats.get("requests_waiting", 0))
            state["pool_closed"] = store.pool.closed
            state["observed_at"] = time.monotonic()
            if event:
                state["runtime_events"].append({"event": event, "at": time.monotonic(),
                                                "leases": state["leases"], "stats": stats})
            save()

    def opened(store):
        original_open(store)
        stores.append(store)
        snapshot(store, "open")

    def closed(store):
        snapshot(store, "close_begin")
        original_close(store)
        snapshot(store, "close_end")
        stop.set()

    def failed(store, pool):
        original_failed(store, pool)  # diagnostic only, never restart anything
        snapshot(store, "reconnect_failed")

    def requested(client, method, path, budget, **kwargs):
        local.budget = {"budget_id": id(budget), "budget_started": budget.started,
                        "budget_seconds": budget.seconds}
        try:
            return original_request(client, method, path, budget, **kwargs)
        finally:
            local.budget = {}

    PostgresStore.open = opened
    PostgresStore.close = closed
    PostgresStore._reconnect_failed = failed
    PeerClient._request = requested

    def observe():
        last_command = None
        while not stop.wait(0.05):
            if not stores:
                continue
            store = stores[-1]
            command_file = Path("/tmp/ipfs-test-control.json")
            try:
                command = json.loads(command_file.read_text()) if command_file.exists() else {}
                if command.get("id") and command["id"] != last_command:
                    last_command = command["id"]
                    action = command.get("action")
                    if action == "hold":
                        for _ in range(store.settings.max_size):
                            held.append(store.pool.getconn(timeout=store.settings.acquire_timeout))
                    elif action == "release":
                        while held:
                            store.pool.putconn(held.pop())
                    else:
                        raise ValueError("unknown runtime test command")
                    with lock:
                        state["held"] = len(held)
                        state["command_done"] = last_command
                        save()
                snapshot(store)
            except Exception as exc:
                with lock:
                    state["observer_error"] = type(exc).__name__
                    save()

    threading.Thread(target=observe, name="test-stats-observer", daemon=True).start()
