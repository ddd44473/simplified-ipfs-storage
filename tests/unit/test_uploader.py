"""Uploader unit tests (R11, R13)."""

from __future__ import annotations

import httpx
import pytest

from uploader.app import create_app
from uploader.generate import generate_ppm, sha256_hex


def test_generate_ppm_reproducible() -> None:
    """Same seed produces byte-identical PPM (6.1)."""
    data1 = generate_ppm(42)
    data2 = generate_ppm(42)
    assert data1 == data2
    assert len(data1) == 640 * 480 * 3 + len(b"P6\n640 480\n255\n")


def test_generate_ppm_different_seeds() -> None:
    """Different seeds produce different PPMs."""
    assert generate_ppm(1) != generate_ppm(2)


def test_sha256_hex() -> None:
    """SHA-256 hex digest is lowercase and correct length."""
    h = sha256_hex(b"test")
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


def make_uploader_client(handler, *, slots: int = 1) -> tuple[httpx.Client, object]:
    """Create a TestClient for uploader with a mock transport."""
    from fastapi.testclient import TestClient

    app = create_app(transport=httpx.MockTransport(handler))
    client = TestClient(app)
    return client, app


def test_upload_success_returns_cid_seed_size_sha256() -> None:
    """POST /uploads returns cid, seed, size, sha256 on success (6.2)."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        assert request.url.path == "/files"
        assert request.method == "PUT"
        return httpx.Response(200, json={"cid": "a" * 64})

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={"seed": 123})
    assert response.status_code == 200
    payload = response.json()
    assert set(payload.keys()) == {"cid", "seed", "size", "sha256"}
    assert payload["cid"] == "a" * 64
    assert payload["seed"] == 123
    assert payload["size"] > 0
    assert len(payload["sha256"]) == 64


def test_upload_random_seed_when_none_provided() -> None:
    """When no seed is provided, a random one is chosen and returned."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={"cid": "b" * 64})

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={})
    assert response.status_code == 200
    payload = response.json()
    assert "seed" in payload
    assert isinstance(payload["seed"], int)
    assert 0 <= payload["seed"] < 2**31


def test_upload_connection_refused_maps_to_503() -> None:
    """Connection refused -> 503 unavailable (6.3)."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={"seed": 1})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "unavailable"


def test_upload_timeout_maps_to_504() -> None:
    """Timeout -> 504 deadline_exceeded (6.3)."""

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timeout")

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={"seed": 1})
    assert response.status_code == 504
    assert response.json()["error"]["code"] == "deadline_exceeded"


def test_upload_node_http_error_forwarded() -> None:
    """Node's HTTP error is forwarded with same status and code (6.3)."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(413, json={"error": {"code": "too_large", "message": "file too big"}})

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={"seed": 1})
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "too_large"


def test_upload_unreadable_response_maps_to_502() -> None:
    """Unreadable/invalid node response -> 502 bad_gateway (6.3)."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not json")

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={"seed": 1})
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "bad_gateway"


def test_upload_invalid_cid_in_response_maps_to_502() -> None:
    """Invalid CID in node response -> 502 bad_gateway."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"cid": "invalid"})

    client, _ = make_uploader_client(handler)
    response = client.post("/uploads", json={"seed": 1})
    assert response.status_code == 502
    assert response.json()["error"]["code"] == "bad_gateway"


def test_node_retry_after_is_preserved() -> None:
    client, _ = make_uploader_client(lambda _: httpx.Response(503, headers={"Retry-After": "1"},
        json={"error": {"code": "unavailable", "message": "busy"}}))
    response = client.post("/uploads")
    assert response.status_code == 503
    assert response.headers["retry-after"] == "1"


def test_redirect_is_not_a_successful_upload() -> None:
    client, _ = make_uploader_client(lambda _: httpx.Response(302, json={"cid": "a" * 64}))
    response = client.post("/uploads")
    assert response.status_code == 502


@pytest.mark.asyncio
async def test_concurrent_uploads_second_gets_503_with_retry_after() -> None:
    """Second concurrent POST /uploads gets 503 with Retry-After: 1 (6.4)."""
    import asyncio
    import threading

    from httpx import AsyncClient, ASGITransport, MockTransport

    first_started = threading.Event()
    first_done = threading.Event()

    def slow_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/files":
            if not first_started.is_set():
                # First request - signal it started, then hold
                first_started.set()
                # Wait until test tells us to release
                import time
                timeout = 0
                while not first_done.is_set() and timeout < 50:
                    time.sleep(0.01)
                    timeout += 1
                return httpx.Response(200, json={"cid": "c" * 64})
            else:
                # Second request - wait for first to start, then it should get 503 immediately
                first_started.wait()
                return httpx.Response(200, json={"cid": "c" * 64})
        return httpx.Response(200, json={"cid": "c" * 64})

    app = create_app(transport=MockTransport(slow_handler))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        async def do_upload():
            return await client.post("/uploads", json={"seed": 1})

        task1 = asyncio.create_task(do_upload())
        await asyncio.to_thread(first_started.wait)
        await asyncio.sleep(0.01)
        task2 = asyncio.create_task(do_upload())
        first_done.set()
        results = await asyncio.gather(task1, task2)

    statuses = [r.status_code for r in results]
    assert 200 in statuses
    assert 503 in statuses
    for r in results:
        if r.status_code == 503:
            assert r.headers.get("Retry-After") == "1"


@pytest.mark.asyncio
async def test_health_and_docs_available_under_load() -> None:
    """/health and /docs remain available when generation slot is busy (6.4, 6.8)."""
    import asyncio
    import threading

    from httpx import AsyncClient, ASGITransport, MockTransport

    first_started = threading.Event()
    first_done = threading.Event()

    def slow_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/files":
            first_started.set()
            import time
            timeout = 0
            while not first_done.is_set() and timeout < 50:
                time.sleep(0.01)
                timeout += 1
            return httpx.Response(200, json={"cid": "d" * 64})
        return httpx.Response(200)

    app = create_app(transport=MockTransport(slow_handler))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        task = asyncio.create_task(client.post("/uploads", json={"seed": 1}))
        await asyncio.to_thread(first_started.wait)
        await asyncio.sleep(0.01)

        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json() == {"status": "ok"}

        docs_resp = await client.get("/docs")
        assert docs_resp.status_code == 200

        openapi_resp = await client.get("/openapi.json")
        assert openapi_resp.status_code == 200

        first_done.set()
        await task


def test_invalid_seed_type_returns_422() -> None:
    """Non-integer seed -> 422 invalid_request."""
    client, _ = make_uploader_client(lambda r: httpx.Response(200, json={"cid": "e" * 64}))
    response = client.post("/uploads", json={"seed": "not-an-int"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"


def test_boolean_seed_rejected() -> None:
    """Boolean seed -> 422 invalid_request."""
    client, _ = make_uploader_client(lambda r: httpx.Response(200, json={"cid": "f" * 64}))
    response = client.post("/uploads", json={"seed": True})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
