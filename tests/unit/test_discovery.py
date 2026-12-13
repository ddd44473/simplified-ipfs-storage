"""Discovery has no data transfer or external service dependencies."""

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

from ipfs_node.app import create_app
from ipfs_node.discovery import Discovery, normalize_url
from ipfs_node.settings import NodeSettings
from ipfs_node.peer import PeerClient
from support.memory_store import MemoryStore


def test_registry_registration_and_self_exclusion():
    app = create_app(NodeSettings(None, self_url="http://node1:8000"), store=MemoryStore())
    with TestClient(app) as client:
        assert client.get("/internal/peers").json() == {"peers": ["http://node1:8000"]}
        for _ in range(2):
            response = client.post("/internal/peers", json={"url": "http://NODE2:8000/"})
            assert response.json() == {"peers": ["http://node1:8000", "http://node2:8000"]}
        assert app.state.discovery.snapshot() == ("http://node2:8000",)
        assert client.post("/internal/peers", json={"url": "http://user:pass@node"}).status_code == 422


def test_refresh_retains_list_on_error_and_rebuilds_after_restart():
    registry = Discovery("http://node1", None)
    failing = False

    def handle(request):
        if failing:
            return httpx.Response(503)
        registry.register("http://node2")
        return httpx.Response(200, json={"peers": list(registry.members())})

    node = Discovery("http://node2", "http://node1", transport=httpx.MockTransport(handle))
    node.open()
    try:
        node.refresh()
        assert node.snapshot() == ("http://node1",)
        registry.register("http://node3")
        node.refresh()
        assert node.snapshot() == ("http://node1", "http://node3")
        failing = True
        with pytest.raises(httpx.HTTPStatusError):
            node.refresh()
        assert node.snapshot() == ("http://node1", "http://node3")
        failing = False
        registry = Discovery("http://node1", None)
        node.refresh()
        assert registry.members() == ("http://node1", "http://node2")
    finally:
        node.close()


async def test_loop_is_cancelled_and_client_is_closed(monkeypatch):
    node = Discovery("http://node2", "http://node1")
    node.open()
    refreshed = asyncio.Event()
    monkeypatch.setattr(node, "refresh", lambda: None)
    original_sleep = asyncio.sleep

    async def sleep(_seconds):
        refreshed.set()
        await original_sleep(3600)

    monkeypatch.setattr("ipfs_node.discovery.asyncio.sleep", sleep)
    task = asyncio.create_task(node.run())
    await refreshed.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    node.close()
    assert node.client.is_closed


@pytest.mark.parametrize("value", ["https://node", "http://node/path", "http://node?x=1", "", None])
def test_invalid_origin(value):
    with pytest.raises(ValueError):
        normalize_url(value)


def test_target_views_share_pool_without_mutating_original():
    seen = []
    peer = PeerClient(NodeSettings("http://legacy"), transport=httpx.MockTransport(
        lambda request: (seen.append(str(request.url)) or httpx.Response(204)),
    ))
    try:
        target = peer.for_url("http://new")
        target.put_block("abc", b"x", peer.new_budget())
        peer.put_block("def", b"y", peer.new_budget())
        assert target.client is peer.client
        assert seen == ["http://new/internal/blocks/abc", "http://legacy/internal/blocks/def"]
    finally:
        peer.close()
