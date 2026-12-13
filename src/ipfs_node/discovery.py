"""Small in-memory HTTP registry for the trusted teaching network."""

from __future__ import annotations

import asyncio
import logging
from threading import Lock
from urllib.parse import urlsplit

import httpx

from common.workers import run_in_worker

logger = logging.getLogger(__name__)


def normalize_url(value: str) -> str:
    """Accept an HTTP origin, not credentials or a file API path."""
    if not isinstance(value, str) or any(c.isspace() for c in value):
        raise ValueError("invalid node URL")
    parsed = urlsplit(value)
    if (parsed.scheme != "http" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise ValueError("expected an HTTP origin")
    port = parsed.port
    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"http://{host}" + (f":{port}" if port not in (None, 80) else "")


class Discovery:
    def __init__(
        self, self_url: str, registry_url: str | None,
        *, transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.self_url = normalize_url(self_url)
        self.registry_url = normalize_url(registry_url) if registry_url else None
        self._members = (self.self_url,)
        self._lock = Lock()
        self._transport = transport
        self.client: httpx.Client | None = None

    def open(self) -> None:
        self.client = httpx.Client(timeout=2.0, transport=self._transport, follow_redirects=False)

    def close(self) -> None:
        if self.client is not None:
            self.client.close()

    def members(self) -> tuple[str, ...]:
        with self._lock:
            return self._members

    def snapshot(self) -> tuple[str, ...]:
        return tuple(url for url in self.members() if url != self.self_url)

    def register(self, url: str) -> tuple[str, ...]:
        url = normalize_url(url)
        with self._lock:
            self._members = tuple(dict.fromkeys((*self._members, url)))
            return self._members

    def refresh(self) -> None:
        """Replace only after the complete response has been validated."""
        assert self.client is not None and self.registry_url is not None
        response = self.client.post(
            f"{self.registry_url}/internal/peers", json={"url": self.self_url},
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict) or not isinstance(payload.get("peers"), list):
            raise ValueError("invalid peer list")
        members = tuple(dict.fromkeys(normalize_url(url) for url in payload["peers"]))
        with self._lock:
            self._members = members

    async def run(self) -> None:
        while True:
            try:
                await run_in_worker(self.refresh)
            except (httpx.HTTPError, ValueError):
                logger.warning("registry exchange failed; retaining known peers")
            await asyncio.sleep(5)
