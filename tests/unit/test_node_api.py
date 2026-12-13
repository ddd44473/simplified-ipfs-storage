"""HTTP contract tests for the node (R03-R06, R08, R13, R15)."""

from __future__ import annotations

import asyncio
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from httpx import ASGITransport

from common.errors import ApiError
from ipfs_node.app import _limited_receive, create_app
from ipfs_node.content import cid_for, manifest_for_data, serialize_manifest
from ipfs_node.peer import Budget, PeerFailure
from ipfs_node.settings import NodeSettings
from support.memory_store import MemoryStore


class FakePeer:
    """In-memory peer that records every inter-node operation."""

    def __init__(self) -> None:
        self.blocks: dict[str, bytes] = {}
        self.manifests: dict[str, bytes] = {}
        self.calls: list[tuple[str, str]] = []
        self.fail_put: str | None = None
        self.bad_get = False
        self.not_found = False
        self.delay = 0.0
        self.barrier: threading.Barrier | None = None
        self.drop_cids: set[str] = set()
        self.lost_ack_cids: set[str] = set()

    def new_budget(self) -> Budget:
        return Budget(30)

    def _wait(self) -> None:
        if self.barrier is not None:
            self.barrier.wait(timeout=5)
        if self.delay:
            time.sleep(self.delay)

    def put_block(self, cid: str, data: bytes, budget: Budget) -> None:
        self._wait()
        if self.fail_put == "block":
            raise PeerFailure(503, "unavailable", "peer down")
        if cid in self.drop_cids:
            self.drop_cids.remove(cid)
            raise PeerFailure(503, "unavailable", "block dropped")
        if cid in self.lost_ack_cids:
            self.lost_ack_cids.remove(cid)
            self.blocks[cid] = data
            raise PeerFailure(504, "deadline_exceeded", "acknowledgement lost")
        self.calls.append(("put_block", cid))
        self.blocks[cid] = data

    def put_manifest(self, cid: str, raw: bytes, budget: Budget) -> None:
        if self.fail_put == "manifest":
            raise PeerFailure(504, "deadline_exceeded", "peer budget")
        self.calls.append(("put_manifest", cid))
        self.manifests[cid] = raw

    def get_block(self, cid: str, budget: Budget) -> bytes:
        self._wait()
        if self.not_found:
            raise PeerFailure(404, "not_found", "not found")
        if self.bad_get:
            return b"corrupted"
        if cid not in self.blocks:
            raise PeerFailure(404, "not_found", "not found")
        return self.blocks[cid]

    def get_manifest(self, cid: str, budget: Budget) -> bytes:
        if self.not_found:
            raise PeerFailure(404, "not_found", "not found")
        if self.bad_get:
            return b"{}"
        if cid not in self.manifests:
            raise PeerFailure(404, "not_found", "not found")
        return self.manifests[cid]


@pytest.fixture
def node(tmp_path) -> SimpleNamespace:
    root = tmp_path / "node"
    settings = NodeSettings(peer_url="http://peer:8000")
    store = MemoryStore()
    peer = FakePeer()
    app = create_app(settings, store=store, peer=peer)
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, app=app, store=store, peer=peer, settings=settings)


def upload(client: TestClient, data: bytes):
    return client.put("/files", files={"file": ("data.bin", data, "application/octet-stream")})


def test_public_routes_and_acknowledged_replication(node) -> None:
    data = bytes(i % 251 for i in range(300_000))
    response = upload(node.client, data)
    assert response.status_code == 200, response.text
    cid = response.json()["cid"]
    raw, parts = manifest_for_data(data)
    assert cid == cid_for(raw)
    assert [call[0] for call in node.peer.calls] == ["put_block"] * len(set(cid_for(p) for p in parts)) + [
        "put_manifest"
    ]
    file_response = node.client.get(f"/files/{cid}")
    assert file_response.status_code == 200
    assert file_response.content == data
    assert file_response.headers["content-type"].startswith("application/octet-stream")
    manifest_response = node.client.get(f"/manifests/{cid}")
    assert manifest_response.content == raw
    assert manifest_response.headers["content-type"].startswith("application/json")
    assert node.client.get(f"/blocks/{cid_for(parts[0])}").content == parts[0]


def test_upload_is_not_successful_without_replica_ack(node) -> None:
    node.peer.fail_put = "manifest"
    response = upload(node.client, b"hello")
    assert response.status_code == 504
    assert response.json()["error"]["code"] == "deadline_exceeded"
    node.peer.fail_put = "block"
    response = upload(node.client, b"hello")
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "unavailable"


@pytest.mark.parametrize("data", [b"", b"no replica"])
def test_upload_without_configured_peer_is_unavailable(tmp_path, data) -> None:
    settings = NodeSettings(peer_url=None)
    store = MemoryStore()
    raw, _ = manifest_for_data(b"")
    cid = store.write_manifest(raw)
    with TestClient(create_app(settings, store=store)) as client:
        response = upload(client, data)
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "unavailable"
        assert client.get("/files/" + cid).content == b""
        assert client.get("/health").status_code == 200
    assert store.blocks == {}
    assert store.manifests == {cid: raw}


def test_internal_routes_are_local_and_idempotent(node) -> None:
    data = b"internal-block"
    cid = cid_for(data)
    assert node.client.put(f"/internal/blocks/{cid}", content=data).status_code == 204
    assert node.client.put(f"/internal/blocks/{cid}", content=data).status_code == 204
    assert node.client.get(f"/internal/blocks/{cid}").content == data
    assert node.client.get(f"/internal/blocks/{'b' * 64}").status_code == 404
    assert node.peer.calls == []
    node.store.blocks[cid] = b"tampered"
    response = node.client.get(f"/internal/blocks/{cid}")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "corrupt_data"
    assert node.peer.calls == []


def test_manifest_conflict_when_chunks_missing(node) -> None:
    raw = serialize_manifest([cid_for(b"missing")], 1)
    response = node.client.put(f"/internal/manifests/{cid_for(raw)}", content=raw)
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "conflict"
    assert cid_for(raw) not in node.store.manifests


def test_error_envelopes_and_statuses(node) -> None:
    cases = [
        (node.client.get("/does-not-exist"), 404, "not_found"),
        (node.client.post("/files"), 405, "method_not_allowed"),
        (node.client.get("/blocks/not-a-cid"), 422, "invalid_request"),
        (node.client.get(f"/blocks/{'a' * 64}"), 404, "not_found"),
        (node.client.put("/files", data=b"x" * (9 * 1024 * 1024)), 413, "too_large"),
        (node.client.put("/internal/blocks/" + "a" * 64, content=b"x" * 300_000), 413, "too_large"),
    ]
    for response, status, code in cases:
        assert response.status_code == status, (response.status_code, response.text)
        assert response.json()["error"]["code"] == code, response.text


def test_unexpected_error_and_overload_priority(node) -> None:
    def broken_read(_cid):
        raise RuntimeError("disk failed")

    node.store.read_block = broken_read  # type: ignore[method-assign]
    cid = "a" * 64
    with TestClient(node.app, raise_server_exceptions=False) as client:
        response = client.get(f"/internal/blocks/{cid}")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"


def test_body_timeout_error() -> None:
    async def slow_receive():
        time.sleep(0.03)
        return {"type": "http.request", "body": b"x", "more_body": False}

    receive = _limited_receive(slow_receive, 1024, 0.01, time.monotonic)
    with pytest.raises(ApiError) as exc:
        asyncio.run(receive())
    assert exc.value.status == 408
    assert exc.value.code == "request_timeout"


def test_silent_client_body_receive_has_a_deadline() -> None:
    async def silent_receive():
        await asyncio.sleep(10)
        return {"type": "http.request", "body": b"", "more_body": False}

    async def check():
        receive = _limited_receive(silent_receive, 1024, 0.02, time.monotonic)
        with pytest.raises(ApiError) as exc:
            await asyncio.wait_for(receive(), timeout=0.2)
        assert exc.value.status == 408

    asyncio.run(check())


def test_body_limit_precedes_internal_cid_validation(node) -> None:
    response = node.client.put("/internal/blocks/invalid", content=b"x" * 262145)
    assert response.status_code == 413


def test_method_error_preserves_allow_header(node) -> None:
    response = node.client.post("/files")
    assert response.status_code == 405
    assert "PUT" in response.headers["allow"]


def test_file_retrieval_uses_one_budget_for_all_missing_objects(node) -> None:
    data = b"A" * 262144 + b"B"
    raw, parts = manifest_for_data(data)
    node.store.write_manifest(raw)
    now = [0.0]
    node.peer.new_budget = lambda: Budget(30, lambda: now[0])

    def delayed_block(cid, budget):
        now[0] += 16
        budget.check()
        return {cid_for(part): part for part in parts}[cid]

    node.peer.get_block = delayed_block
    response = node.client.get("/files/" + cid_for(raw))
    assert response.status_code == 504


def test_multipart_field_requirements(node) -> None:
    cid = cid_for(b"x")
    assert node.client.put("/files", files={"wrong": ("a", b"x")}).status_code == 422
    assert node.client.put(
        "/files", files=[("file", ("a", b"x")), ("file", ("b", b"y"))]
    ).status_code == 422
    assert not node.store.blocks
    assert node.client.put(f"/internal/blocks/{cid}", content=b"x").status_code == 204
    assert node.client.put(f"/internal/blocks/{cid}", content=b"wrong").status_code == 422


@pytest.mark.parametrize("content_type,body", [
    ("multipart/form-data", b"--x--"),
    ("multipart/form-data; boundary=x", b"not-a-multipart-body"),
])
def test_malformed_multipart_is_422_without_publication(node, content_type, body) -> None:
    response = node.client.put("/files", content=body, headers={"Content-Type": content_type})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert not node.store.blocks
    assert not node.store.manifests


def test_body_limit_precedes_malformed_multipart(node) -> None:
    response = node.client.put("/files", content=b"x" * (node.settings.max_multipart_bytes + 1),
                               headers={"Content-Type": "multipart/form-data"})
    assert response.status_code == 413


def test_huge_integer_manifest_is_422_without_publication(node) -> None:
    raw = b'{"chunk_size":262144,"chunks":[],"size":' + b"9" * 5000 + b',"version":1}'
    response = node.client.put("/internal/manifests/" + cid_for(raw), content=raw)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert not node.store.manifests
    # The same bytes must be treated as a corrupt local object, not an internal exception.
    node.store.manifests[cid_for(raw)] = raw
    node.peer.not_found = True
    response = node.client.get("/manifests/" + cid_for(raw))
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "corrupt_data"
    node.peer.not_found = False
    node.peer.manifests[cid_for(raw)] = raw
    del node.store.manifests[cid_for(raw)]
    response = node.client.get("/manifests/" + cid_for(raw))
    assert response.status_code == 502
    assert cid_for(raw) not in node.store.manifests


def test_lazy_recovery_and_peer_error_priority(node) -> None:
    data = b"remote block"
    cid = cid_for(data)
    raw, parts = manifest_for_data(b"remote block")
    file_cid = cid_for(raw)
    node.peer.manifests[file_cid] = raw
    node.peer.blocks[cid] = data
    response = node.client.get(f"/files/{file_cid}")
    assert response.status_code == 200
    assert response.content == b"remote block"
    assert node.store.read_block(cid) == data
    assert node.store.read_manifest(file_cid) == raw

    node.store.manifests[file_cid] = b"broken"
    node.peer.not_found = True
    response = node.client.get(f"/manifests/{file_cid}")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "corrupt_data"
    node.peer.not_found = False

    node.store.blocks[cid] = b"broken"
    node.peer.bad_get = True
    response = node.client.get(f"/blocks/{cid}")
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "bad_gateway"
    assert node.store.blocks[cid] == b"broken"


def test_eight_mib_boundary_and_corrupt_last_chunk(node) -> None:
    payload = bytes(i % 251 for i in range(8 * 1024 * 1024))
    accepted = upload(node.client, payload)
    assert accepted.status_code == 200, accepted.text
    cid = accepted.json()["cid"]
    assert node.client.get(f"/files/{cid}").content == payload
    rejected = upload(node.client, payload + b"x")
    assert rejected.status_code == 413
    assert rejected.json()["error"]["code"] == "too_large"

    from ipfs_node.content import parse_manifest

    manifest = parse_manifest(node.store.read_manifest(cid))
    last_cid = manifest["chunks"][-1]
    node.store.blocks[last_cid] = b"corrupt"
    node.peer.not_found = True
    response = node.client.get(f"/files/{cid}")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "corrupt_data"
    assert response.content != payload


def test_health_docs_openapi_and_peer_independence(node) -> None:
    node.peer.not_found = True
    assert node.client.get("/health").json() == {"status": "ok"}
    assert node.client.get("/docs").status_code == 200
    schema = node.client.get("/openapi.json").json()
    paths = schema["paths"]
    for path in ("/files", "/files/{cid}", "/manifests/{cid}", "/blocks/{cid}", "/internal/blocks/{cid}",
                 "/internal/manifests/{cid}", "/health"):
        assert path in paths


@pytest.mark.asyncio
async def test_capacity_and_internal_requests_continue(tmp_path) -> None:
    root = tmp_path / "node"
    settings = NodeSettings(peer_url="http://peer:8000")
    peer = FakePeer()
    peer.barrier = threading.Barrier(2, timeout=10)
    peer.delay = 0.4
    app = create_app(settings, store=MemoryStore(), peer=peer)
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        first = asyncio.create_task(client.put("/files", files={"file": ("a", b"one")}))
        second = asyncio.create_task(client.put("/files", files={"file": ("b", b"two")}))
        await asyncio.sleep(0.15)
        third = await client.put("/files", files={"file": ("c", b"three")})
        assert third.status_code == 503
        assert third.headers["Retry-After"] == "1"
        bad_cid_while_busy = await client.get("/blocks/not-a-cid")
        assert bad_cid_while_busy.status_code == 503
        assert bad_cid_while_busy.json()["error"]["code"] == "unavailable"
        data = b"local"
        cid = cid_for(data)
        await client.put(f"/internal/blocks/{cid}", content=data)
        internal = await client.get(f"/internal/blocks/{cid}")
        assert internal.status_code == 200
        assert internal.content == data
        r1, r2 = await asyncio.gather(first, second)
        assert r1.status_code == r2.status_code == 200
