"""FastAPI service that generates a file and uploads it to one node."""

from __future__ import annotations

import secrets

import httpx
from fastapi import Body, FastAPI
from pydantic import BaseModel, ConfigDict, field_validator

from common.api_schema import CID_SCHEMA, ERROR_RESPONSES, success_schema
from common.errors import ApiError, install_error_handlers, limiter, unavailable
from common.workers import run_in_worker

from .generate import generate_ppm, sha256_hex
from .settings import UploaderSettings


class UploadRequest(BaseModel):
    model_config = ConfigDict(strict=True)

    seed: int | None = None

    @field_validator("seed", mode="before")
    @classmethod
    def _reject_bool(cls, value: int | None) -> int | None:
        if isinstance(value, bool):
            raise ValueError("seed must be an integer")
        return value


def create_app(
    settings: UploaderSettings | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    settings = settings or UploaderSettings.from_env()
    app = FastAPI(title="uploader", version="0.1.0", responses=ERROR_RESPONSES)
    app.state.settings = settings
    app.state.transport = transport
    app.state.limiters = {}
    install_error_handlers(app)

    def upload(seed: int, data: bytes) -> dict[str, object]:
        timeout = httpx.Timeout(
            connect=settings.connect_timeout,
            read=settings.read_timeout,
            write=settings.write_timeout,
            pool=settings.pool_timeout,
        )
        try:
            with httpx.Client(timeout=timeout, transport=app.state.transport, follow_redirects=False) as client:
                response = client.put(
                    f"{settings.node_url}/files",
                    files={"file": ("image.ppm", data, "application/octet-stream")},
                )
        except httpx.ConnectError as exc:
            raise ApiError(503, "unavailable", "node connection refused") from exc
        except httpx.TimeoutException as exc:
            raise ApiError(504, "deadline_exceeded", "node did not answer in time") from exc
        except httpx.HTTPError as exc:
            raise ApiError(502, "bad_gateway", f"node request failed: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            try:
                error = response.json()["error"]
                code, message = error["code"], error["message"]
                if not isinstance(code, str) or not isinstance(message, str):
                    raise ValueError
            except (ValueError, KeyError, TypeError):
                raise ApiError(502, "bad_gateway", "node returned an unreadable error")
            headers = {key: response.headers[key] for key in ("Retry-After", "Allow") if key in response.headers}
            raise ApiError(response.status_code, code, message, headers=headers)
        if response.status_code != 200:
            raise ApiError(502, "bad_gateway", "node returned an unexpected status")
        try:
            payload = response.json()
            cid = payload["cid"]
            if not isinstance(cid, str) or len(cid) != 64 or any(c not in "0123456789abcdef" for c in cid):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise ApiError(502, "bad_gateway", "node returned an invalid response")
        return {
            "cid": cid,
            "seed": seed,
            "size": len(data),
            "sha256": sha256_hex(data),
        }

    @app.post("/uploads", response_model=None, responses=success_schema("application/json", {
        "type": "object", "required": ["cid", "seed", "size", "sha256"],
        "additionalProperties": False,
        "properties": {"cid": CID_SCHEMA, "seed": {"type": "integer"},
                       "size": {"type": "integer", "minimum": 0}, "sha256": CID_SCHEMA},
    }))
    async def create_upload(payload: UploadRequest | None = Body(default=None)) -> dict[str, object]:
        sem = limiter(app, "generation", settings.generation_slots)
        if sem.locked():
            raise unavailable()
        async with sem:
            seed = payload.seed if payload is not None and payload.seed is not None else secrets.randbelow(2**31)
            data = await run_in_worker(generate_ppm, seed)
            return await run_in_worker(upload, seed, data)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
