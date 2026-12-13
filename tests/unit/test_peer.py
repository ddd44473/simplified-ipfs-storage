"""Peer client retries, budgets, limits and replication checks (R03, R08, R09)."""

from __future__ import annotations

import httpx
import pytest

from ipfs_node.content import cid_for, serialize_manifest
from ipfs_node.peer import Budget, PeerClient, PeerFailure
from ipfs_node.settings import NodeSettings
from ipfs_node.storage_errors import ConflictObject
from support.memory_store import MemoryStore

PEER = "http://peer:8000"


def make_client(handler, *, budget: float = 30, clock=None, sleep=None) -> tuple[PeerClient, list[float]]:
    settings = NodeSettings(peer_url=PEER, peer_budget=budget)
    sleeps: list[float] = []
    client = PeerClient(
        settings,
        transport=httpx.MockTransport(handler),
        clock=clock,
        sleep=sleep or (lambda seconds: sleeps.append(seconds)),
    )
    return client, sleeps


def test_phase_timeouts_and_three_attempts() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(204)

    client, sleeps = make_client(handler)
    assert client.client.timeout.connect == 1.0
    assert client.client.timeout.read == 2.0
    assert client.client.timeout.write == 2.0
    assert client.client.timeout.pool == 0.5
    client.put_block("a" * 64, b"x", client.new_budget())
    assert calls == 3
    assert sleeps == [0.1, 0.3]


def test_exhausted_attempts_and_no_nested_retries() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("refused", request=request)

    client, sleeps = make_client(handler)
    with pytest.raises(PeerFailure) as exc:
        client.put_block("a" * 64, b"x", client.new_budget())
    assert (exc.value.status, exc.value.code) == (503, "unavailable")
    assert calls == 3
    assert sleeps == [0.1, 0.3]


def test_retry_after_is_honoured() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(503, headers={"Retry-After": "1"}, json={"error": {"code": "unavailable", "message": "busy"}})
        return httpx.Response(204)

    client, sleeps = make_client(handler)
    client.put_block("a" * 64, b"x", client.new_budget())
    assert calls == 2
    assert sleeps == [1.0]


@pytest.mark.parametrize("status", [404, 409, 413, 422])
def test_validation_type_errors_are_not_retried(status: int) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        from common.errors import STATUS_CODES
        return httpx.Response(status, json={"error": {"code": STATUS_CODES[status], "message": "stop"}})

    client, sleeps = make_client(handler)
    with pytest.raises(PeerFailure) as exc:
        client.put_block("a" * 64, b"x", client.new_budget())
    assert exc.value.status == status
    assert calls == 1
    assert sleeps == []


@pytest.mark.parametrize("status,body", [
    (404, b"not-json"), (409, b'{"error":{}}'),
    (422, b'{"error":{"code":"arbitrary","message":"oops"}}'),
    (418, b'{"error":{"code":"bad_gateway","message":"oops"}}'),
    (503, b"not-json"), (504, b"null"), (500, b"[]"),
    (404, b'{"error":{"code":1,"message":"oops"}}'),
    (404, b'{"error":{"code":"not_found","message":null}}'),
])
def test_invalid_peer_errors_are_502_without_retry(status, body) -> None:
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(status, content=body)
    client, sleeps = make_client(handler)
    with pytest.raises(PeerFailure) as exc:
        client.get_block("a" * 64, client.new_budget())
    assert (exc.value.status, exc.value.code) == (502, "bad_gateway")
    assert len(calls) == 1 and sleeps == []
    client.close()


@pytest.mark.parametrize("status", [200, 404, 503])
def test_invalid_peer_encoding_is_502_without_retry(status) -> None:
    calls = []
    def handler(request):
        calls.append(request)
        return httpx.Response(status, headers={"Content-Encoding": "gzip"},
                              stream=httpx.ByteStream(b"invalid-gzip"))
    client, sleeps = make_client(handler)
    with pytest.raises(PeerFailure) as exc:
        client.get_block("a" * 64, client.new_budget())
    assert (exc.value.status, exc.value.code) == (502, "bad_gateway")
    assert len(calls) == 1 and sleeps == []
    client.close()


def test_block_and_manifest_response_limits() -> None:
    def oversized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (256 * 1024 + 1))

    client, sleeps = make_client(oversized)
    with pytest.raises(PeerFailure) as exc:
        client.get_block("b" * 64, client.new_budget())
    assert (exc.value.status, exc.value.code) == (502, "bad_gateway")

    def big_manifest(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (16 * 1024 + 1))

    client2, _ = make_client(big_manifest)
    with pytest.raises(PeerFailure):
        client2.get_manifest("c" * 64, client2.new_budget())


def test_soft_monotonic_budget_prevents_new_attempts() -> None:
    now = [100.0]
    calls = 0
    sleeps: list[float] = []

    def advance(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        now[0] += 29.0
        return httpx.Response(503, json={"error": {"code": "unavailable", "message": "busy"}})

    client, _ = make_client(handler, budget=30, clock=lambda: now[0], sleep=advance)
    with pytest.raises(PeerFailure) as exc:
        client.put_block("a" * 64, b"x", client.new_budget())
    assert (exc.value.status, exc.value.code) == (504, "deadline_exceeded")
    # 1 second remains: do not begin a phase whose timeout is 2 seconds.
    assert calls == 1
    assert sleeps == [0.1]


def test_push_replication_order_and_full_acknowledgement() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        return httpx.Response(204)

    client, _ = make_client(handler)
    first = b"A" * 100
    second = b"B" * 100
    raw = serialize_manifest([cid_for(first), cid_for(second)], 200)
    budget = client.new_budget()
    for cid in (cid_for(first), cid_for(second)):
        client.put_block(cid, {"a": first, "b": second}["a" if cid == cid_for(first) else "b"], budget)
    client.put_manifest(cid_for(raw), raw, budget)
    assert [path for _, path in seen] == [
        f"/internal/blocks/{cid_for(first)}",
        f"/internal/blocks/{cid_for(second)}",
        f"/internal/manifests/{cid_for(raw)}",
    ]
    assert all(method == "PUT" for method, _ in seen)


def test_manifest_conflict_on_wrong_chunk_length(tmp_path) -> None:
    root = tmp_path / "node"
    settings = NodeSettings(peer_url=None)
    store = MemoryStore()
    short = b"short"
    store.write_block(short)
    raw = serialize_manifest([cid_for(short)], 262144)
    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)


@pytest.mark.parametrize("status", [200, 201, 202, 302])
def test_write_requires_exact_204_acknowledgement(status: int) -> None:
    client, _ = make_client(lambda _: httpx.Response(status))
    with pytest.raises(PeerFailure) as exc:
        client.put_block("a" * 64, b"x", client.new_budget())
    assert (exc.value.status, exc.value.code) == (502, "bad_gateway")


def test_final_network_failure_after_budget_has_deadline_priority() -> None:
    now = [0.0]
    calls = [0]

    def handler(request):
        calls[0] += 1
        now[0] += 11
        raise httpx.ReadTimeout("test timeout", request=request)

    client, _ = make_client(handler, clock=lambda: now[0])
    with pytest.raises(PeerFailure) as exc:
        client.get_block("a" * 64, client.new_budget())
    assert exc.value.status == 504
    assert calls[0] == 3
