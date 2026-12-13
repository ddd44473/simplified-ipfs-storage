"""Test-only observer is passive: no pool demand, recreation or SQL replay."""

import runpy
import threading
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "integration" / "runtime_instrumentation.py"


def test_observer_callbacks_only_snapshot_public_stats(monkeypatch):
    class Pool:
        closed = False
        def getconn(self, *args, **kwargs):
            pytest.fail("passive observations must not create demand")

    class Store:
        def __init__(self):
            self.pool = Pool()
            self.failures = 0
            self.open_calls = 0
            self.close_calls = 0
        def open(self):
            self.open_calls += 1
        def close(self):
            self.close_calls += 1
            self.pool.closed = True
        def _reconnect_failed(self, pool):
            assert pool is self.pool
            self.failures += 1
        def get_stats(self):
            return {"pool_size": 0, "pool_available": 0, "requests_waiting": 0,
                    "reconnect_failures": self.failures}

    class Peer:
        def _request(self, method, path, budget, **kwargs):
            assert local.budget["budget_seconds"] == 30
            raise RuntimeError("original failure")

    threads = []
    class Thread:
        def __init__(self, **kwargs):
            threads.append(kwargs)
        def start(self):
            pass

    monkeypatch.setattr("ipfs_node.storage.PostgresStore", Store)
    monkeypatch.setattr("ipfs_node.peer.PeerClient", Peer)
    module = runpy.run_path(str(SCRIPT))
    monkeypatch.setattr(module["threading"], "Thread", Thread)
    local = threading.local()
    state = {"leases": 0}
    module["install_runtime"](state, threading.RLock(), lambda: None, local)
    store = Store()
    pool = store.pool
    store.open()
    store._reconnect_failed(pool)
    assert store.pool is pool and store.open_calls == 1
    assert state["stats"]["pool_size"] == 0
    assert state["stats"]["reconnect_failures"] == 1
    assert [e["event"] for e in state["runtime_events"]] == ["open", "reconnect_failed"]
    class Budget:
        started = 100
        seconds = 30
    with pytest.raises(RuntimeError, match="original failure"):
        Peer()._request("GET", "/internal/blocks/" + "a" * 64, Budget())
    assert local.budget == {}
    store.close()
    assert store.close_calls == 1 and state["pool_closed"]
    assert [e["event"] for e in state["runtime_events"]][-2:] == ["close_begin", "close_end"]
    assert len(threads) == 1 and threads[0]["daemon"] is True
