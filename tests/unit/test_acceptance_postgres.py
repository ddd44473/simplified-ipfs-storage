"""Autonomous safety/negative proofs for real-test helpers; no Docker or DB."""

import json
import runpy
import sys
import types
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from psycopg_pool import ConnectionPool

from ipfs_node.content import cid_for
from ipfs_node.peer import PeerClient, PeerFailure
from ipfs_node.settings import NodeSettings
SQL = runpy.run_path(str(Path(__file__).parents[1] / "integration" / "acceptance_sql.py"))
mutate_object_sql = SQL["mutate_object_sql"]
object_rows_sql = SQL["object_rows_sql"]
verify_rows = SQL["verify_rows"]

INSTRUMENTATION = runpy.run_path(str(Path(__file__).parents[1] / "integration" / "sitecustomize.py"))


@pytest.mark.parametrize("node,table,cid", [
    ("postgres1", "blocks", "a" * 64),
    ("node1", "tmp", "a" * 64),
    ("node1", "blocks; DROP TABLE ipfs.blocks", "a" * 64),
    ("node1", "blocks", "' OR true --"),
    ("node1", "blocks", "A" * 64),
])
def test_sql_mutations_reject_non_test_targets(node, table, cid):
    with pytest.raises(ValueError):
        mutate_object_sql(node, table, cid, b"data")
    with pytest.raises(ValueError):
        object_rows_sql(node, table, [cid])


@pytest.mark.parametrize("rows", [
    [],
    [{"cid": cid_for(b"data"), "data": b"data".hex()}] * 2,
    [{"cid": cid_for(b"data"), "data": b"other".hex()}],
    [{"cid": "a" * 64, "data": b"data".hex()}],
])
def test_sql_audit_rejects_missing_duplicate_wrong_bytes_or_cid(rows):
    with pytest.raises(AssertionError):
        verify_rows(rows, {cid_for(b"data"): b"data"})


def test_sql_audit_exact_bytes_and_safe_hex():
    data = b"\x00\xff'; DROP TABLE nope --"
    cid = cid_for(data)
    verify_rows([{"cid": cid, "data": data.hex()}], {cid: data})
    query = mutate_object_sql("node1", "blocks", cid, data)
    assert "DROP TABLE" not in query
    assert f"decode('{data.hex()}','hex')" in query


def install_instrumentation(monkeypatch, tmp_path):
    # Register restoration before installing transparent public API wrappers.
    monkeypatch.setattr(httpx.Client, "send", httpx.Client.send)
    monkeypatch.setattr(ConnectionPool, "connection", ConnectionPool.connection)
    path = tmp_path / "audit.json"
    INSTRUMENTATION["install"](str(path))
    return path


def test_http_audit_counts_all_failed_peer_attempts(monkeypatch, tmp_path):
    path = install_instrumentation(monkeypatch, tmp_path)

    def failed(request):
        raise httpx.ConnectError("fake refused", request=request)

    peer = PeerClient(NodeSettings(peer_url="http://peer"),
                      transport=httpx.MockTransport(failed), sleep=lambda _: None)
    try:
        with pytest.raises(PeerFailure):
            peer.put_block("a" * 64, b"x", peer.new_budget())
    finally:
        peer.close()
    state = json.loads(path.read_text())
    assert len(state["http_attempts"]) == 3
    assert all(event["method"] == "PUT" and event["leases"] == 0 for event in state["http_attempts"])
    assert all(set(event) == {"method", "path", "at", "leases"} for event in state["http_attempts"])


def test_pool_audit_preserves_exception_and_releases_counter(monkeypatch, tmp_path):
    sentinel = object()

    @contextmanager
    def connection(self, *args, **kwargs):
        yield sentinel

    monkeypatch.setattr(ConnectionPool, "connection", connection)
    path = install_instrumentation(monkeypatch, tmp_path)
    with pytest.raises(RuntimeError, match="original failure"):
        with ConnectionPool.connection(object()) as conn:
            assert conn is sentinel
            assert json.loads(path.read_text())["leases"] == 1
            raise RuntimeError("original failure")
    state = json.loads(path.read_text())
    assert state["leases"] == 0 and state["max_leases"] == 1


def test_exec_python_cannot_reset_running_servers_instrumentation(monkeypatch, tmp_path):
    import sys
    path = tmp_path / "audit.json"
    path.write_text('{"existing":"server counters"}')
    monkeypatch.setenv("IPFS_TEST_AUDIT", "1")
    monkeypatch.setenv("IPFS_TEST_AUDIT_PATH", str(path))
    monkeypatch.setattr(sys, "argv", ["-c", "read audit file"])
    original = httpx.Client.send
    runpy.run_path(str(Path(__file__).parents[1] / "integration" / "sitecustomize.py"))
    assert httpx.Client.send is original
    assert json.loads(path.read_text()) == {"existing": "server counters"}


def test_runtime_audit_observes_sqlstate_and_timeout_extensions(monkeypatch, tmp_path):
    @contextmanager
    def broken_connection(self, *args, **kwargs):
        class LockFailure(Exception):
            sqlstate = "55P03"
        raise LockFailure("private database detail must not be recorded")
        yield  # pragma: no cover
    monkeypatch.setattr(ConnectionPool, "connection", broken_connection)
    monkeypatch.setattr(httpx.Client, "send", lambda *args, **kwargs: httpx.Response(204))
    runtime = types.ModuleType("runtime_instrumentation")
    runtime.install_runtime = lambda state, lock, save, local: setattr(
        local, "budget", {"budget_id": 11, "budget_started": 100, "budget_seconds": 30})
    monkeypatch.setitem(sys.modules, "runtime_instrumentation", runtime)
    target = tmp_path / "runtime.json"
    INSTRUMENTATION["install"](str(target), runtime=True)
    with pytest.raises(Exception, match="private database detail"):
        with ConnectionPool.connection(object()):
            pass
    phases = {"pool": 0.5, "connect": 1.0, "write": 2.0, "read": 2.0}
    request = httpx.Request("PUT", "http://peer/internal/blocks/" + "a" * 64,
                            extensions={"timeout": phases})
    with httpx.Client() as client:
        assert client.send(request).status_code == 204
    state = json.loads(target.read_text())
    assert state["leases"] == 0
    assert state["db_errors"][0]["sqlstate"] == "55P03"
    assert "private database detail" not in target.read_text()
    event = state["http_attempts"][0]
    assert event["budget_id"] == 11 and event["budget_seconds"] == 30
    assert event["timeouts"] == phases
