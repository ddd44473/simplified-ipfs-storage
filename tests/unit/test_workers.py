"""Every data operation runs outside the loop and retains capacity on cancel."""

import asyncio
import threading

import httpx
import pytest

from ipfs_node.app import create_app
from ipfs_node.content import cid_for, manifest_for_data
from ipfs_node.settings import NodeSettings
from ipfs_node.peer import Budget
from ipfs_node.storage_errors import StorageInternalError
from support.memory_store import MemoryStore


@pytest.mark.parametrize("route,method,operation,kind", [
    ("/internal/blocks/", "PUT", "write_block", "block"),
    ("/internal/manifests/", "PUT", "accept_manifest", "manifest"),
    ("/internal/blocks/", "GET", "read_block", "block"),
    ("/internal/manifests/", "GET", "read_manifest", "manifest"),
    ("/blocks/", "GET", "read_block", "block"),
    ("/manifests/", "GET", "read_manifest", "manifest"),
    ("/files/", "GET", "read_manifest", "manifest"),
    ("/files", "PUT", "write_block", "block"),
])
@pytest.mark.asyncio
async def test_worker_retains_capacity_on_cancel(route, method, operation, kind, monkeypatch):
    settings = NodeSettings(peer_url=None, internal_slots=1, user_slots=1)
    store = MemoryStore()
    data = b"slow storage"
    raw, _ = manifest_for_data(data)
    store.write_block(data)
    store.write_manifest(raw)
    body = data if kind == "block" else raw
    started, release = threading.Event(), threading.Event()
    threads = []
    loop_thread = threading.get_ident()
    original = getattr(store, operation)

    def slow(*args):
        threads.append(threading.get_ident())
        started.set()
        assert release.wait(5)
        return original(*args)

    monkeypatch.setattr(store, operation, slow)
    class Peer:
        def new_budget(self):
            return Budget(30)
        def put_block(self, *args):
            pass
        def put_manifest(self, *args):
            pass

    app = create_app(settings, store=store, peer=Peer())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        if route == "/files":
            pending = asyncio.create_task(client.put(route, files={"file": ("data.bin", data)}))
        else:
            pending = asyncio.create_task(client.request(method, route + cid_for(body), content=body if method == "PUT" else b""))
        try:
            assert await asyncio.to_thread(started.wait, 2)
            for path in ("/health", "/docs", "/openapi.json"):
                assert (await asyncio.wait_for(client.get(path), 1)).status_code == 200
            pending.cancel()
            await asyncio.sleep(0)
            pending.cancel()
            await asyncio.sleep(0)
            assert not pending.done()
            blocked_route = "/internal/blocks/" if route.startswith("/internal") else "/blocks/"
            response = await client.get(blocked_route + cid_for(data))
            assert response.status_code == 503
            assert response.headers["Retry-After"] == "1"
        finally:
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await pending
        assert threads and all(t != loop_thread for t in threads)
        assert not app.state.workers
        url = "/files/" + cid_for(raw) if route == "/files" else route + cid_for(body)
        assert (await client.get(url)).status_code == 200


@pytest.mark.parametrize("operation,kind", [("write_block", "blocks"), ("accept_manifest", "manifests")])
@pytest.mark.asyncio
async def test_storage_failure_releases_capacity(monkeypatch, operation, kind):
    settings = NodeSettings(peer_url=None, internal_slots=1)
    store = MemoryStore()
    data = b"storage error"
    raw, _ = manifest_for_data(data)
    store.write_block(data)
    body = data if kind == "blocks" else raw

    def fail(_):
        raise StorageInternalError("private path and SQL must not be exposed")

    monkeypatch.setattr(store, operation, fail)
    app = create_app(settings, store=store)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.put(f"/internal/{kind}/{cid_for(body)}", content=body)
        assert response.status_code == 500
        assert response.json()["error"]["code"] == "internal_error"
        assert "private" not in response.text
        assert not app.state.workers
        assert (await client.get("/internal/blocks/" + cid_for(data))).status_code == 200
