"""Bounded HTTP client for all inter-node requests."""

from __future__ import annotations

import json
import time
from copy import copy
from dataclasses import replace
from typing import Callable

import httpx

from common.errors import STATUS_CODES, ApiError

from .settings import NodeSettings


class PeerFailure(ApiError):
    """An error caused by the peer; carries the client-facing status and code."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(status, code, message)


def _from_response(status: int, payload: bytes) -> PeerFailure:
    try:
        data = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise PeerFailure(502, "bad_gateway", "unreadable peer error") from exc
    if not isinstance(data, dict) or set(data) != {"error"}:
        raise PeerFailure(502, "bad_gateway", "invalid peer error envelope")
    error = data["error"]
    expected = STATUS_CODES.get(status) if status != 400 else None
    allowed_codes = {"internal_error", "corrupt_data"} if status == 500 else {expected}
    if (expected is None or not isinstance(error, dict)
            or set(error) != {"code", "message"}
            or not isinstance(error["code"], str)
            or error["code"] not in allowed_codes
            or not isinstance(error["message"], str)):
        raise PeerFailure(502, "bad_gateway", "invalid peer error schema or status")
    return PeerFailure(status, error["code"], error["message"])


class Budget:
    """Soft monotonic wall-clock budget for one user operation."""

    def __init__(self, seconds: float, clock: Callable[[], float] | None = None) -> None:
        self.seconds = seconds
        self.clock = clock or time.monotonic
        self.started = self.clock()

    @property
    def remaining(self) -> float:
        return self.seconds - (self.clock() - self.started)

    @property
    def elapsed(self) -> float:
        return self.clock() - self.started

    def check(self, needed: float = 0.0) -> None:
        if self.remaining <= needed:
            raise PeerFailure(504, "deadline_exceeded", "peer budget exhausted")


class PeerClient:
    """Three retries, phase timeouts and a shared soft budget.

    ``transport``, ``clock`` and ``sleep`` are injectable so unit tests can use a
    fake peer without network or real waiting.
    """

    def __init__(
        self,
        settings: NodeSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.settings = settings
        self.clock = clock or time.monotonic
        self.sleep = sleep or time.sleep
        self.client = httpx.Client(
            timeout=httpx.Timeout(
                connect=settings.connect_timeout,
                read=settings.read_timeout,
                write=settings.write_timeout,
                pool=settings.pool_timeout,
            ),
            transport=transport,
            follow_redirects=False,
        )

    def new_budget(self) -> Budget:
        return Budget(self.settings.peer_budget, self.clock)

    def for_url(self, url: str) -> "PeerClient":
        """A target view sharing the HTTP pool, without mutating another request."""
        target = copy(self)
        target.settings = replace(self.settings, peer_url=url)
        return target

    def _wait(self, delay: float, budget: Budget) -> None:
        budget.check(delay)
        self.sleep(delay)

    def _error_body(self, response: httpx.Response, budget: Budget) -> bytes:
        collected = bytearray()
        for piece in response.iter_bytes():
            budget.check()
            if len(collected) + len(piece) > 16 * 1024:
                raise PeerFailure(502, "bad_gateway", "peer error exceeds size limit")
            collected.extend(piece)
        return bytes(collected)

    def _request(
        self,
        method: str,
        path: str,
        budget: Budget,
        *,
        content: bytes | None = None,
        limit: int | None = None,
    ) -> bytes | None:
        url = f"{self.settings.peer_url}{path}"
        last_status = 0
        retry_after = 0.0
        last_failure: PeerFailure | None = None
        for attempt in range(self.settings.max_attempts):
            budget.check()
            if attempt:
                wait = (
                    retry_after
                    if last_status in (503, 504) and retry_after
                    else self.settings.retry_delays[min(attempt - 1, len(self.settings.retry_delays) - 1)]
                )
                self._wait(wait, budget)
            budget.check(max(self.settings.pool_timeout, self.settings.connect_timeout,
                             self.settings.read_timeout, self.settings.write_timeout))
            try:
                with self.client.stream(method, url, content=content) as response:
                    if response.status_code >= 400:
                        failure = _from_response(response.status_code, self._error_body(response, budget))
                        if response.status_code in (503, 504):
                            retry_after = _retry_after(response)
                            last_failure = failure
                            last_status = response.status_code
                            continue
                        raise failure
                    expected = 204 if method == "PUT" else 200
                    if response.status_code != expected:
                        raise PeerFailure(502, "bad_gateway", "unexpected peer response status")
                    if limit is None:
                        budget.check()
                        return None
                    collected: list[bytes] = []
                    total = 0
                    for piece in response.iter_bytes():
                        total += len(piece)
                        if total > limit:
                            raise PeerFailure(502, "bad_gateway", "peer response exceeds size limit")
                        budget.check()
                        collected.append(piece)
                    return b"".join(collected)
            except httpx.DecodingError as exc:
                raise PeerFailure(502, "bad_gateway", "invalid peer content encoding") from exc
            except (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                last_status = 0
                last_failure = PeerFailure(503, "unavailable", f"peer network failure: {type(exc).__name__}")
            except PeerFailure:
                raise
        if last_failure is not None:
            budget.check()
            raise last_failure
        raise PeerFailure(503, "unavailable", "peer unavailable")

    def put_block(self, cid: str, data: bytes, budget: Budget) -> None:
        self._request("PUT", f"/internal/blocks/{cid}", budget, content=data)

    def put_manifest(self, cid: str, raw: bytes, budget: Budget) -> None:
        self._request("PUT", f"/internal/manifests/{cid}", budget, content=raw)

    def get_block(self, cid: str, budget: Budget) -> bytes:
        result = self._request("GET", f"/internal/blocks/{cid}", budget, limit=self.settings.max_block_bytes)
        return bytes(result)

    def get_manifest(self, cid: str, budget: Budget) -> bytes:
        result = self._request(
            "GET", f"/internal/manifests/{cid}", budget, limit=self.settings.max_manifest_bytes
        )
        return bytes(result)

    def close(self) -> None:
        self.client.close()


def _retry_after(response: httpx.Response) -> float:
    value = response.headers.get("Retry-After")
    try:
        return max(0.0, float(value)) if value is not None else 0.0
    except ValueError:
        return 0.0
