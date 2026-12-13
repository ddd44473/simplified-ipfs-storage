"""Multi-peer behavior, with real PeerClient and a mocked HTTP transport."""

import httpx
import pytest
from fastapi.testclient import TestClient

from ipfs_node.app import create_app
from ipfs_node.content import cid_for, manifest_for_data
from ipfs_node.peer import PeerClient
from ipfs_node.settings import NodeSettings
from support.memory_store import MemoryStore


def error(status, code, message="original peer error"):
    return httpx.Response(status, json={"error": {"code": code, "message": message}})


def setup_node(handler, *, discovery=True, clock=None):
    settings = NodeSettings(
        "http://one", self_url="http://local" if discovery else None,
        max_attempts=1,
    )
    peer = PeerClient(settings, transport=httpx.MockTransport(handler), clock=clock)
    store = MemoryStore()
    app = create_app(settings, store=store, peer=peer)
    if discovery:
        for url in ("http://one", "http://two"):
            app.state.discovery.register(url)
    return app, peer, store


def upload(client, data=b"new data"):
    return client.put("/files", files={"file": ("file.bin", data)})


@pytest.mark.parametrize("failed_host", ["one", "two"])
def test_one_complete_replica_suffices(failed_host):
    manifests = []

    def handle(request):
        if request.url.host == failed_host:
            return error(503, "unavailable")
        if "/manifests/" in request.url.path:
            manifests.append(request.url.host)
        return httpx.Response(204)

    app, peer, store = setup_node(handle)
    try:
        with TestClient(app) as client:
            response = upload(client)
            assert response.status_code == 200
            assert store.read_manifest(response.json()["cid"])
            assert len(manifests) == 1
    finally:
        peer.close()


def test_partial_copies_do_not_count():
    def handle(request):
        return error(409, "conflict") if "/manifests/" in request.url.path else httpx.Response(204)

    app, peer, _ = setup_node(handle)
    try:
        with TestClient(app) as client:
            assert upload(client).status_code == 409
    finally:
        peer.close()


def test_additional_replica_cannot_cancel_success_on_budget_exhaustion():
    now = [0.0]

    def handle(request):
        if request.url.host == "two":
            now[0] = 31.0
        return httpx.Response(204)

    app, peer, _ = setup_node(handle, clock=lambda: now[0])
    try:
        with TestClient(app) as client:
            assert upload(client).status_code == 200
    finally:
        peer.close()


@pytest.mark.parametrize("status,code", [
    (409, "conflict"), (500, "internal_error"), (502, "bad_gateway"),
    (503, "unavailable"), (504, "deadline_exceeded"),
])
def test_static_upload_preserves_exact_error(status, code):
    app, peer, _ = setup_node(lambda request: error(status, code), discovery=False)
    try:
        with TestClient(app) as client:
            response = upload(client)
            assert response.status_code == status
            assert response.json() == {"error": {"code": code, "message": "original peer error"}}
    finally:
        peer.close()


def test_empty_list_rejects_upload_before_writes_and_allows_local_reads():
    app = create_app(NodeSettings(None, self_url="http://local"), store=MemoryStore())
    with TestClient(app) as client:
        assert upload(client).status_code == 503
        assert not app.state.store.blocks and not app.state.store.manifests
        raw, parts = manifest_for_data(b"local")
        for part in parts:
            app.state.store.write_block(part)
        cid = app.state.store.write_manifest(raw)
        assert client.get(f"/files/{cid}").content == b"local"
        assert client.get("/files/" + "a" * 64).status_code == 404
        app.state.store.blocks[cid_for(parts[0])] = b"corrupt"
        assert client.get(f"/files/{cid}").status_code == 500


@pytest.mark.parametrize("first", ["missing", "down", "corrupt"])
def test_lazy_search_uses_next_source_and_caches_without_internal_forwarding(first):
    data = b"old file" * 40000
    raw, parts = manifest_for_data(data)
    objects = {cid_for(part): part for part in parts}
    objects[cid_for(raw)] = raw
    calls = []

    def handle(request):
        calls.append((request.method, request.url.host, request.url.path))
        if request.url.host == "one":
            if first == "corrupt":
                return httpx.Response(200, content=b"wrong")
            return error(404, "not_found") if first == "missing" else error(503, "unavailable")
        return httpx.Response(200, content=objects[request.url.path.rsplit("/", 1)[1]])

    app, peer, _ = setup_node(handle)
    try:
        with TestClient(app) as client:
            cid = cid_for(raw)
            assert client.get(f"/internal/manifests/{cid}").status_code == 404
            assert calls == []
            assert client.get(f"/files/{cid}").content == data
            previous = len(calls)
            assert client.get(f"/files/{cid}").content == data
            assert client.get(f"/internal/manifests/{cid}").content == raw
            assert len(calls) == previous
            assert all(method == "GET" for method, _, _ in calls)
    finally:
        peer.close()


@pytest.mark.parametrize("status,code", [
    (404, "not_found"), (409, "conflict"), (500, "internal_error"),
    (503, "unavailable"), (504, "deadline_exceeded"),
])
def test_static_read_preserves_exact_error(status, code):
    app, peer, _ = setup_node(lambda request: error(status, code), discovery=False)
    try:
        with TestClient(app) as client:
            response = client.get("/files/" + "a" * 64)
            assert response.status_code == status
            assert response.json() == {"error": {"code": code, "message": "original peer error"}}
    finally:
        peer.close()
