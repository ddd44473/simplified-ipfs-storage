"""In-memory storage contract used only by autonomous tests."""

from __future__ import annotations

import threading

from ipfs_node.content import InvalidManifest, cid_for, expected_chunk_lengths, parse_manifest
from ipfs_node.storage_errors import (
    ConflictObject,
    CorruptObject,
    MissingObject,
    StorageUnavailable,
)


class MemoryStore:
    """Small reference implementation of the storage contract for tests."""

    def __init__(self, *, max_block_bytes: int = 262_144, max_manifest_bytes: int = 16_384) -> None:
        self.max_block_bytes = max_block_bytes
        self.max_manifest_bytes = max_manifest_bytes
        self.blocks: dict[str, bytes] = {}
        self.manifests: dict[str, bytes] = {}
        self.available = True
        self.closed = False
        self._lock = threading.RLock()

    def _ensure_available(self) -> None:
        if self.closed:
            raise StorageUnavailable("storage is closed")
        if not self.available:
            raise StorageUnavailable("storage is unavailable")

    def open(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    def write_block(self, data: bytes) -> str:
        self._ensure_available()
        if len(data) > self.max_block_bytes:
            raise ValueError("block exceeds size limit")
        cid = cid_for(data)
        with self._lock:
            self.blocks[cid] = bytes(data)
        return cid

    def write_manifest(self, raw: bytes) -> str:
        self._ensure_available()
        parse_manifest(raw, max_bytes=self.max_manifest_bytes)
        cid = cid_for(raw)
        with self._lock:
            self.manifests[cid] = bytes(raw)
        return cid

    def read_block(self, cid: str) -> bytes:
        self._ensure_available()
        with self._lock:
            data = self.blocks.get(cid)
        if data is None:
            raise MissingObject(cid)
        if cid_for(data) != cid or len(data) > self.max_block_bytes:
            raise CorruptObject(cid)
        return data

    def read_manifest(self, cid: str) -> bytes:
        self._ensure_available()
        with self._lock:
            raw = self.manifests.get(cid)
        if raw is None:
            raise MissingObject(cid)
        if cid_for(raw) != cid:
            raise CorruptObject(cid)
        try:
            parse_manifest(raw, max_bytes=self.max_manifest_bytes)
        except InvalidManifest as exc:
            raise CorruptObject(cid) from exc
        return raw

    def accept_manifest(self, raw: bytes) -> str:
        self._ensure_available()
        manifest = parse_manifest(raw, max_bytes=self.max_manifest_bytes)
        lengths = expected_chunk_lengths(manifest)
        with self._lock:
            for chunk_cid, length in zip(manifest["chunks"], lengths):
                data = self.blocks.get(chunk_cid)
                if data is None:
                    raise ConflictObject(f"missing chunk {chunk_cid}")
                if len(data) != length:
                    raise ConflictObject(f"wrong length for chunk {chunk_cid}")
                if cid_for(data) != chunk_cid:
                    raise ConflictObject(f"corrupt chunk {chunk_cid}")
            cid = cid_for(raw)
            self.manifests[cid] = bytes(raw)
        return cid

    def health(self) -> None:
        self._ensure_available()

    def corrupt_block(self, cid: str, data: bytes) -> None:
        """Test helper that simulates physical row corruption."""
        with self._lock:
            self.blocks[cid] = bytes(data)
