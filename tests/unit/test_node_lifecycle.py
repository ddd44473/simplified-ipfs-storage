"""Lifespan ownership, draining workers, and safe DB error boundaries."""

import asyncio
import threading
from contextlib import contextmanager

import httpx
import pytest
from fastapi.testclient import TestClient

import ipfs_node.app as node_module
from ipfs_node.app import create_app
from ipfs_node.content import cid_for, serialize_manifest
from ipfs_node.settings import NodeSettings
from ipfs_node.storage_errors import StorageInternalError, StorageUnavailable
from ipfs_node.settings import DatabaseSettings, Secret
from ipfs_node.storage import PostgresStore
from psycopg_pool import PoolTimeout, TooManyRequests
from support.memory_store import MemoryStore


def test_factory_does_not_read_secret_or_construct_pool(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("factory performed I/O")

    monkeypatch.setattr(node_module.DatabaseSettings, "from_env", forbidden)
    monkeypatch.setattr(node_module, "PostgresStore", forbidden)
    app = create_app(NodeSettings(peer_url=None))
    assert app.state.store is None


@pytest.mark.parametrize("failure", [None, "open", "peer"])
def test_owned_resources_start_and_cleanup_in_workers(monkeypatch, failure):
    events = []
    caller_thread = threading.get_ident()

    def record(event):
        assert threading.get_ident() != caller_thread
        events.append(event)

    class OwnedStore(MemoryStore):
        def open(self):
            record("open")
            if failure == "open":
                raise StorageInternalError("PRIVATE driver credentials")

        def close(self):
            record("close-store")

    class OwnedPeer:
        def close(self):
            record("close-peer")

    store = OwnedStore()

    def settings():
        record("settings")
        return object()

    def construct(*args, **kwargs):
        record("construct")
        return store

    def peer(*args):
        record("peer")
        if failure == "peer":
            raise RuntimeError("PRIVATE http client config")
        return OwnedPeer()

    monkeypatch.setattr(node_module.DatabaseSettings, "from_env", settings)
    monkeypatch.setattr(node_module, "PostgresStore", construct)
    monkeypatch.setattr(node_module, "PeerClient", peer)
    app = create_app(NodeSettings(peer_url="http://peer"))
    assert events == []
    if failure:
        with pytest.raises(RuntimeError, match="storage startup failed") as raised:
            with TestClient(app):
                pytest.fail("startup unexpectedly succeeded")
        assert raised.value.__suppress_context__
        assert str(raised.value) == "storage startup failed"
    else:
        with TestClient(app) as client:
            assert client.get("/health").status_code == 200
        assert events[-2:] == ["close-peer", "close-store"]
    assert events[-1] == "close-store"
    assert events.count("close-store") == 1


def test_external_resources_are_never_opened_or_closed():
    class External(MemoryStore):
        def open(self):
            pytest.fail("fixture owns opening")

        def close(self):
            pytest.fail("fixture owns closing")

    class Peer:
        def close(self):
            pytest.fail("fixture owns closing")

    with TestClient(create_app(NodeSettings(peer_url=None), store=External(), peer=Peer())) as client:
        assert client.get("/health").status_code == 200


def test_partial_startup_cleanup_does_not_replace_primary_failure_or_leak(monkeypatch, caplog):
    class Broken(MemoryStore):
        def open(self):
            raise StorageInternalError("PRIVATE primary")
        def close(self):
            raise RuntimeError("PRIVATE cleanup")

    monkeypatch.setattr(node_module.DatabaseSettings, "from_env", lambda: object())
    monkeypatch.setattr(node_module, "PostgresStore", lambda *a, **k: Broken())
    with pytest.raises(RuntimeError, match="storage startup failed"):
        with TestClient(create_app(NodeSettings(peer_url=None))):
            pytest.fail("startup succeeded")
    assert "PRIVATE" not in caplog.text
    assert "StorageInternalError" in caplog.text


def test_driver_logs_do_not_include_raw_messages(caplog):
    import logging
    with caplog.at_level(logging.WARNING):
        logging.getLogger("psycopg.pool").warning("PRIVATE password %s", "secret-value")
        logging.getLogger("psycopg").warning("PRIVATE rollback", exc_info=RuntimeError("secret-value"))
    assert "PRIVATE" not in caplog.text
    assert "secret-value" not in caplog.text
    assert "storage driver event" in caplog.text


@pytest.mark.asyncio
async def test_shutdown_drains_work_before_closing_owned_store(monkeypatch):
    started, release = threading.Event(), threading.Event()
    events = []

    class OwnedStore(MemoryStore):
        def read_block(self, cid):
            started.set()
            assert release.wait(5)
            events.append("work-finished")
            return b"data"

        def close(self):
            events.append("close")

    monkeypatch.setattr(node_module.DatabaseSettings, "from_env", lambda: object())
    monkeypatch.setattr(node_module, "PostgresStore", lambda *a, **k: OwnedStore())
    app = create_app(NodeSettings(peer_url=None))
    lifespan = app.router.lifespan_context(app)
    await lifespan.__aenter__()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        request = asyncio.create_task(client.get("/internal/blocks/" + cid_for(b"data")))
        shutdown = None
        try:
            assert await asyncio.to_thread(started.wait, 2)
            shutdown = asyncio.create_task(lifespan.__aexit__(None, None, None))
            await asyncio.sleep(0)
            assert app.state.stopping
            assert not shutdown.done()
            assert events == []
            assert (await client.get("/health")).status_code == 503
        finally:
            release.set()
            await request
            if shutdown:
                await shutdown
    assert events == ["work-finished", "close"]


@pytest.mark.parametrize("error,status", [(StorageUnavailable, 503), (StorageInternalError, 500)])
@pytest.mark.parametrize("method,path,operation", [
    ("GET", "/blocks/", "read_block"),
    ("GET", "/internal/blocks/", "read_block"),
    ("GET", "/manifests/", "read_manifest"),
    ("GET", "/internal/manifests/", "read_manifest"),
    ("GET", "/files/", "read_manifest"),
    ("PUT", "/internal/blocks/", "write_block"),
    ("PUT", "/internal/manifests/", "accept_manifest"),
    ("GET", "/health", "health"),
])
def test_db_errors_do_not_become_404_or_peer_fetch(monkeypatch, error, status, method, path, operation):
    store = MemoryStore()
    calls = []

    def fail(*args):
        calls.append(operation)
        raise error("PRIVATE password SQL host")

    class Peer:
        def new_budget(self):
            return None

        def get_block(self, *args):
            pytest.fail("DB failure must not fetch peer")

        get_manifest = get_block

    monkeypatch.setattr(store, operation, fail)
    app = create_app(NodeSettings(peer_url=None), store=store, peer=Peer())
    body = serialize_manifest([], 0) if "manifests" in path else b"data"
    url = path if path == "/health" else path + cid_for(body)
    with TestClient(app) as client:
        response = client.request(method, url, content=body if method == "PUT" else b"")
        assert response.status_code == status
        assert response.json()["error"]["code"] == ("unavailable" if status == 503 else "internal_error")
        assert "PRIVATE" not in response.text
        assert "retry-after" not in response.headers
        assert calls == [operation]
        assert client.get("/docs").status_code == 200
        assert client.get("/openapi.json").status_code == 200
        assert calls == [operation]


def test_early_rejections_do_not_access_unavailable_store(monkeypatch):
    store = MemoryStore()
    def forbidden(*args):
        pytest.fail("early rejection accessed storage")
    for operation in ("read_block", "read_manifest", "write_block", "accept_manifest", "write_manifest"):
        monkeypatch.setattr(store, operation, forbidden)
    with TestClient(create_app(NodeSettings(peer_url=None), store=store)) as client:
        assert client.get("/blocks/invalid").status_code == 422
        assert client.put("/internal/blocks/invalid", content=b"x" * 262145).status_code == 413
        assert client.put("/internal/blocks/" + "a" * 64, content=b"wrong").status_code == 422
        raw = b"{}"
        assert client.put("/internal/manifests/" + cid_for(raw), content=raw).status_code == 422
        assert client.put("/files", content=b"bad", headers={"Content-Type": "multipart/form-data"}).status_code == 422


@pytest.mark.asyncio
async def test_body_timeout_and_quota_reject_before_storage(monkeypatch):
    store = MemoryStore()
    def forbidden(*args):
        pytest.fail("receive/quota rejection accessed storage")
    monkeypatch.setattr(store, "write_block", forbidden)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def stream():
        entered.set()
        await release.wait()
        yield b"x"

    app = create_app(NodeSettings(peer_url=None, user_slots=1, user_body_timeout=0.1), store=store)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        pending = asyncio.create_task(client.put("/files", content=stream()))
        await entered.wait()
        overloaded = await client.get("/blocks/invalid")
        assert overloaded.status_code == 503
        assert overloaded.headers["retry-after"] == "1"
        response = await pending
        assert response.status_code == 408
        assert response.json()["error"]["code"] == "request_timeout"
        assert not app.state.workers


@pytest.mark.asyncio
async def test_slow_health_does_not_block_docs_and_uses_worker(monkeypatch):
    started, release = threading.Event(), threading.Event()
    store = MemoryStore()
    loop_thread = threading.get_ident()

    def health():
        assert threading.get_ident() != loop_thread
        started.set()
        assert release.wait(5)
        raise StorageUnavailable("pool wait exhausted")

    monkeypatch.setattr(store, "health", health)
    app = create_app(NodeSettings(peer_url=None), store=store)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        pending = asyncio.create_task(client.get("/health"))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            for path in ("/docs", "/openapi.json"):
                assert (await asyncio.wait_for(client.get(path), 1)).status_code == 200
            assert not pending.done()
        finally:
            release.set()
            assert (await pending).status_code == 503


@pytest.mark.parametrize("error", [PoolTimeout, TooManyRequests])
def test_pool_exhaustion_health_maps_to_503_without_docs_db_access(monkeypatch, error):
    class Pool:
        check_connection = staticmethod(lambda connection: None)
        def __init__(self, *args, **kwargs):
            self.attempts = 0

        @contextmanager
        def connection(self):
            self.attempts += 1
            raise error("PRIVATE pool")
            yield

    monkeypatch.setattr("ipfs_node.storage.ConnectionPool", Pool)
    store = PostgresStore(DatabaseSettings(password=Secret("test-" * 8)))
    with TestClient(create_app(NodeSettings(peer_url=None), store=store)) as client:
        response = client.get("/health")
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "unavailable"
        assert "retry-after" not in response.headers
        assert client.get("/docs").status_code == 200
        assert client.get("/openapi.json").status_code == 200
        assert store.pool.attempts == 1
