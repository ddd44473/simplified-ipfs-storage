"""FastAPI application for one IPFS node."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.responses import Response
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException
from python_multipart.exceptions import MultipartParseError

from common.api_schema import (
    BINARY_SCHEMA, CID_RESULT_SCHEMA, CID_SCHEMA, ERROR_RESPONSES, body_schema, success_schema,
)
from common.errors import ApiError, install_error_handlers, limiter, unavailable
from common.workers import run_in_worker

from .content import (
    CID_RE,
    InvalidBlock,
    InvalidManifest,
    assemble,
    cid_for,
    manifest_for_data,
    parse_manifest,
)
from .peer import Budget, PeerClient, PeerFailure
from .discovery import Discovery
from .db_errors import safe_diagnostics
from .settings import DatabaseSettings, NodeSettings
from .storage import PostgresStore, Storage
from .storage_errors import (
    ConflictObject, CorruptObject, MissingObject, StorageInternalError, StorageUnavailable,
)

Receive = Callable[[], Awaitable[dict]]
logger = logging.getLogger(__name__)

MANIFEST_SCHEMA = {
    "type": "object", "required": ["chunk_size", "chunks", "size", "version"],
    "additionalProperties": False,
    "properties": {
        "chunk_size": {"type": "integer", "const": 262144},
        "chunks": {"type": "array", "maxItems": 32, "items": CID_SCHEMA},
        "size": {"type": "integer", "minimum": 0, "maximum": 8388608},
        "version": {"type": "integer", "const": 1},
    },
}


def _valid_cid(cid: str) -> str:
    if CID_RE.fullmatch(cid) is None:
        raise ApiError(422, "invalid_request", "invalid CID")
    return cid


def _limited_receive(
    receive: Receive,
    max_bytes: int,
    timeout: float,
    clock: Callable[[], float],
) -> Receive:
    total = 0
    started = clock()

    async def wrapped() -> dict:
        nonlocal total
        remaining = timeout - (clock() - started)
        if remaining <= 0:
            raise ApiError(408, "request_timeout", "request body took too long")
        try:
            message = await asyncio.wait_for(receive(), timeout=remaining)
        except TimeoutError as exc:
            raise ApiError(408, "request_timeout", "request body took too long") from exc
        if message["type"] == "http.request":
            total += len(message.get("body", b""))
            if total > max_bytes:
                raise ApiError(413, "too_large", "request body exceeds limit")
            if clock() - started > timeout:
                raise ApiError(408, "request_timeout", "request body took too long")
        return message

    return wrapped


class CapacityMiddleware:
    """ASGI-level gates running before any body bytes are read."""

    def __init__(self, app, settings: NodeSettings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: dict, receive: Receive, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        method = scope["method"]
        internal = path.startswith("/internal/") and method in ("PUT", "GET")
        user = (
            method in ("PUT", "GET")
            and (path == "/files" or re.fullmatch(r"/(files|manifests|blocks)/[^/]+", path) is not None)
        )
        if not (internal or user):
            await self.app(scope, receive, send)
            return
        app = scope["app"]
        name = "internal" if internal else "user"
        slots = self.settings.internal_slots if internal else self.settings.user_slots
        sem = limiter(app, name, slots)
        if sem.locked():
            await unavailable().response()(scope, receive, send)
            return
        if internal:
            max_bytes = (
                self.settings.max_manifest_bytes
                if "manifests" in path
                else self.settings.max_block_bytes
            )
            timeout = self.settings.internal_body_timeout
        elif path == "/files" and method == "PUT":
            max_bytes = self.settings.max_multipart_bytes
            timeout = self.settings.user_body_timeout
        else:
            max_bytes = 0
            timeout = self.settings.user_body_timeout
        async with sem:
            await self.app(scope, _limited_receive(receive, max_bytes, timeout, time.monotonic), send)


def create_app(
    settings: NodeSettings | None = None,
    *,
    store: Storage | None = None,
    peer: PeerClient | None = None,
) -> FastAPI:
    settings = settings or NodeSettings.from_env()
    if settings.registry_url and not settings.self_url:
        raise ValueError("IPFS_REGISTRY_URL requires IPFS_SELF_URL")
    discovery = Discovery(settings.self_url, settings.registry_url) if settings.self_url else None

    def start_resources() -> None:
        # Secret-file I/O and pool construction/opening belong to the worker.
        if store is None:
            app.state.store = PostgresStore(
                DatabaseSettings.from_env(), max_block_bytes=settings.max_block_bytes,
                max_manifest_bytes=settings.max_manifest_bytes,
            )
            app.state.store.open()
        if peer is None and (settings.peer_url is not None or discovery is not None):
            app.state.peer = PeerClient(settings)
        if discovery is not None:
            discovery.open()

    def close_resources() -> None:
        try:
            if discovery is not None:
                discovery.close()
            if peer is None and app.state.peer is not None:
                app.state.peer.close()
        finally:
            if store is None and app.state.store is not None:
                app.state.store.close()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        app.state.stopping = False
        startup_failed = False
        discovery_task = None
        try:
            try:
                await run_in_worker(start_resources)
            except Exception as exc:
                startup_failed = True
                logger.error("startup failed: %s", safe_diagnostics(exc))
                # Uvicorn logs startup exceptions: do not expose chained
                # driver diagnostics or secret-file content there.
                raise RuntimeError("storage startup failed") from None
            if discovery is not None and discovery.registry_url is not None:
                discovery_task = asyncio.create_task(discovery.run())
            yield
        finally:
            app.state.stopping = True
            if discovery_task is not None:
                discovery_task.cancel()
                with suppress(asyncio.CancelledError):
                    await discovery_task
            if app.state.workers:
                await asyncio.gather(*tuple(app.state.workers))
            try:
                await run_in_worker(close_resources)
            except Exception as exc:
                logger.error("shutdown failed: %s", safe_diagnostics(exc))
                if not startup_failed:
                    raise RuntimeError("resource shutdown failed") from None

    app = FastAPI(title="ipfs-node", version="0.1.0", responses=ERROR_RESPONSES, lifespan=lifespan)
    app.state.settings = settings
    app.state.discovery = discovery
    app.state.store = store
    app.state.peer = peer
    app.state.workers = set()
    app.state.stopping = False
    app.state.limiters = {}
    app.add_middleware(CapacityMiddleware, settings=settings)
    install_error_handlers(app)

    def registry() -> Discovery:
        if discovery is None or discovery.registry_url is not None:
            raise ApiError(404, "not_found", "registry is not configured on this node")
        return discovery

    @app.get("/internal/peers")
    async def get_peers() -> dict[str, list[str]]:
        return {"peers": list(registry().members())}

    @app.post("/internal/peers")
    async def register_peer(request: Request) -> dict[str, list[str]]:
        target = registry()
        try:
            payload = await request.json()
            if not isinstance(payload, dict) or set(payload) != {"url"}:
                raise ValueError("expected a node URL")
            members = target.register(payload["url"])
        except (ValueError, TypeError) as exc:
            raise ApiError(422, "invalid_request", "invalid node URL") from exc
        return {"peers": list(members)}

    async def storage_unavailable(_request: Request, _error: StorageUnavailable):
        return ApiError(503, "unavailable", "storage unavailable").response()

    async def storage_internal(_request: Request, _error: StorageInternalError):
        return ApiError(500, "internal_error", "storage internal error").response()

    app.add_exception_handler(StorageUnavailable, storage_unavailable)
    app.add_exception_handler(StorageInternalError, storage_internal)

    async def data_work(function, *args):
        if app.state.stopping:
            raise ApiError(503, "unavailable", "node is stopping")
        finished = asyncio.get_running_loop().create_future()
        app.state.workers.add(finished)
        try:
            return await run_in_worker(function, *args)
        finally:
            finished.set_result(None)
            app.state.workers.remove(finished)

    def get_peers_snapshot() -> tuple[PeerClient, ...]:
        client = app.state.peer
        if client is None:
            return ()
        if discovery is not None:
            return tuple(client.for_url(url) for url in discovery.snapshot())
        return (client,)

    def fetch_manifest(cid: str, budget: Budget | None = None,
                       peers: tuple[PeerClient, ...] | None = None) -> bytes:
        store = app.state.store
        local_corrupt = False
        try:
            return store.read_manifest(cid)
        except MissingObject:
            pass
        except CorruptObject:
            local_corrupt = True
        peers = get_peers_snapshot() if peers is None else peers
        raw = read_remote("manifest", cid, peers, budget, local_corrupt)
        store.write_manifest(raw)
        return raw

    def fetch_block(cid: str, *, local_corrupt: bool = False, budget: Budget | None = None,
                    peers: tuple[PeerClient, ...] | None = None) -> bytes:
        store = app.state.store
        peers = get_peers_snapshot() if peers is None else peers
        data = read_remote("block", cid, peers, budget, local_corrupt)
        store.write_block(data)
        return data

    def read_remote(kind: str, cid: str, peers: tuple[PeerClient, ...],
                    budget: Budget | None, local_corrupt: bool) -> bytes:
        def missing() -> None:
            if local_corrupt:
                raise ApiError(500, "corrupt_data", f"local {kind} is corrupt")
            raise ApiError(404, "not_found", f"{kind} not found")

        if not peers:
            missing()
        budget = budget if budget is not None else peers[0].new_budget()
        failures: list[PeerFailure] = []
        for target in peers:
            try:
                if kind == "manifest":
                    raw = target.get_manifest(cid, budget)
                    if cid_for(raw) != cid:
                        raise PeerFailure(502, "bad_gateway", "manifest CID mismatch")
                    try:
                        parse_manifest(raw, max_bytes=settings.max_manifest_bytes,
                                       max_chunks=settings.max_manifest_chunks)
                    except InvalidManifest as exc:
                        raise PeerFailure(502, "bad_gateway", "invalid peer manifest") from exc
                else:
                    raw = target.get_block(cid, budget)
                    if cid_for(raw) != cid or len(raw) > settings.max_block_bytes:
                        raise PeerFailure(502, "bad_gateway", "peer block failed validation")
                return raw
            except PeerFailure as exc:
                if discovery is None:
                    if exc.status == 404 and local_corrupt:
                        raise ApiError(500, "corrupt_data", f"local {kind} is corrupt") from exc
                    raise
                failures.append(exc)
        budget.check()
        for failure in failures:
            if failure.status == 502:
                raise failure
        for failure in reversed(failures):
            if failure.status != 404:
                raise failure
        if local_corrupt:
            missing()
        if failures:
            raise failures[-1]
        missing()

    def get_block(cid: str, budget: Budget | None = None,
                  peers: tuple[PeerClient, ...] | None = None) -> bytes:
        store = app.state.store
        local_corrupt = False
        try:
            return store.read_block(cid)
        except MissingObject:
            pass
        except CorruptObject:
            local_corrupt = True
        return fetch_block(cid, local_corrupt=local_corrupt, budget=budget, peers=peers)

    def put_file(data: bytes) -> str:
        peers = get_peers_snapshot()
        client = peers[0] if peers else None
        if client is None:
            raise ApiError(503, "unavailable", "peer is not configured")
        store = app.state.store
        raw, parts = manifest_for_data(data)
        blocks = {cid_for(part): part for part in parts}
        for cid, block in blocks.items():
            store.write_block(block)
        file_cid = store.write_manifest(raw)
        budget = client.new_budget()
        replicated = False
        last_failure = None
        for target in peers:
            try:
                for cid in blocks:
                    budget.check()
                    target.put_block(cid, blocks[cid], budget)
                target.put_manifest(file_cid, raw, budget)
                replicated = True
            except PeerFailure as exc:
                if discovery is None:
                    raise
                last_failure = exc
        if not replicated:
            budget.check()
            assert last_failure is not None
            raise last_failure
        return file_cid

    @app.put(
        "/files", response_model=None,
        responses=success_schema("application/json", CID_RESULT_SCHEMA),
        openapi_extra=body_schema("multipart/form-data", {
            "type": "object", "required": ["file"], "additionalProperties": False,
            "properties": {"file": BINARY_SCHEMA},
        }),
    )
    async def put_files(request: Request) -> dict[str, str]:
        # Force the size/time-limited receive before parsing, so an oversized
        # or non-multipart body is rejected even when the parser would ignore it.
        await request.body()
        try:
            async with request.form() as form:
                files = form.getlist("file")
                if len(files) != 1 or set(form.keys()) != {"file"} or not isinstance(files[0], UploadFile):
                    raise ApiError(422, "invalid_request", "exactly one 'file' field is required")
                data = await files[0].read()
        except StarletteHTTPException as exc:
            if exc.status_code != 400:
                raise
            raise ApiError(422, "invalid_request", "invalid multipart body") from exc
        except MultipartParseError as exc:
            raise ApiError(422, "invalid_request", "invalid multipart body") from exc
        if len(data) > settings.max_file_bytes:
            raise ApiError(413, "too_large", "file exceeds limit")
        cid = await data_work(put_file, data)
        return {"cid": cid}

    def get_file(cid: str) -> Response:
        _valid_cid(cid)
        peers = get_peers_snapshot()
        client = peers[0] if peers else None
        budget = client.new_budget() if client is not None else None
        raw = fetch_manifest(cid, budget, peers)
        try:
            manifest = parse_manifest(
                raw,
                max_bytes=settings.max_manifest_bytes,
                max_chunks=settings.max_manifest_chunks,
            )
        except InvalidManifest as exc:
            raise ApiError(500, "corrupt_data", "manifest is corrupt") from exc
        blocks: dict[str, bytes] = {}
        for chunk_cid in dict.fromkeys(manifest["chunks"]):
            blocks[chunk_cid] = get_block(chunk_cid, budget, peers)
        try:
            content = assemble(manifest, blocks)
        except InvalidBlock as exc:
            raise ApiError(500, "corrupt_data", "file could not be assembled") from exc
        return Response(content=content, media_type="application/octet-stream")

    @app.get("/files/{cid}", response_class=Response,
             responses=success_schema("application/octet-stream", BINARY_SCHEMA))
    async def get_file_route(cid: str) -> Response:
        _valid_cid(cid)
        return await data_work(get_file, cid)

    @app.get("/manifests/{cid}", response_class=Response,
             responses=success_schema("application/json", MANIFEST_SCHEMA))
    async def get_manifest(cid: str) -> Response:
        _valid_cid(cid)
        return Response(content=await data_work(fetch_manifest, cid), media_type="application/json")

    @app.get("/blocks/{cid}", response_class=Response,
             responses=success_schema("application/octet-stream", BINARY_SCHEMA))
    async def get_block_route(cid: str) -> Response:
        _valid_cid(cid)
        return Response(content=await data_work(get_block, cid), media_type="application/octet-stream")

    def save_internal_block(cid: str, data: bytes) -> None:
        _valid_cid(cid)
        if len(data) > settings.max_block_bytes or cid_for(data) != cid:
            raise ApiError(422, "invalid_request", "block does not match CID or exceeds limit")
        app.state.store.write_block(data)

    def save_internal_manifest(cid: str, raw: bytes) -> None:
        _valid_cid(cid)
        if len(raw) > settings.max_manifest_bytes or cid_for(raw) != cid:
            raise ApiError(422, "invalid_request", "manifest does not match CID or exceeds limit")
        try:
            parse_manifest(
                raw,
                max_bytes=settings.max_manifest_bytes,
                max_chunks=settings.max_manifest_chunks,
            )
        except InvalidManifest as exc:
            raise ApiError(422, "invalid_request", "invalid manifest") from exc
        try:
            app.state.store.accept_manifest(raw)
        except ConflictObject as exc:
            raise ApiError(409, "conflict", str(exc)) from exc

    @app.put("/internal/blocks/{cid}", status_code=204, response_class=Response,
             openapi_extra=body_schema("application/octet-stream", BINARY_SCHEMA))
    async def put_internal_block(cid: str, request: Request) -> Response:
        data = await request.body()
        await data_work(save_internal_block, cid, data)
        return Response(status_code=204)

    @app.put("/internal/manifests/{cid}", status_code=204, response_class=Response,
             openapi_extra=body_schema("application/json", MANIFEST_SCHEMA))
    async def put_internal_manifest(cid: str, request: Request) -> Response:
        raw = await request.body()
        await data_work(save_internal_manifest, cid, raw)
        return Response(status_code=204)

    @app.get("/internal/blocks/{cid}", response_class=Response,
             responses=success_schema("application/octet-stream", BINARY_SCHEMA))
    async def get_internal_block(cid: str) -> Response:
        _valid_cid(cid)
        try:
            data = await data_work(app.state.store.read_block, cid)
        except MissingObject as exc:
            raise ApiError(404, "not_found", "block not found") from exc
        except CorruptObject as exc:
            raise ApiError(500, "corrupt_data", "block is corrupt") from exc
        return Response(content=data, media_type="application/octet-stream")

    @app.get("/internal/manifests/{cid}", response_class=Response,
             responses=success_schema("application/json", MANIFEST_SCHEMA))
    async def get_internal_manifest(cid: str) -> Response:
        _valid_cid(cid)
        try:
            raw = await data_work(app.state.store.read_manifest, cid)
        except MissingObject as exc:
            raise ApiError(404, "not_found", "manifest not found") from exc
        except CorruptObject as exc:
            raise ApiError(500, "corrupt_data", "manifest is corrupt") from exc
        return Response(content=raw, media_type="application/json")

    @app.get("/health")
    async def health() -> dict[str, str]:
        await data_work(app.state.store.health)
        return {"status": "ok"}

    return app
