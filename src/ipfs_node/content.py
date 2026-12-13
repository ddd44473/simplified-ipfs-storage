"""Deterministic chunking, content identifiers and manifest handling."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping

from .settings import CHUNK_SIZE, MAX_MANIFEST_BYTES, MAX_MANIFEST_CHUNKS

CID_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_KEYS = ("chunk_size", "chunks", "size", "version")


class InvalidManifest(ValueError):
    """Raised when manifest bytes are not in the accepted canonical form."""


class InvalidBlock(ValueError):
    """Raised when a block does not match its CID or expected length."""


def chunk(data: bytes, chunk_size: int = CHUNK_SIZE) -> list[bytes]:
    """Split bytes into fixed-size chunks, keeping the last short chunk."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


def cid_for(data: bytes) -> str:
    """Lowercase hex SHA-256 of the exact bytes."""
    return hashlib.sha256(data).hexdigest()


def serialize_manifest(
    chunks: list[str],
    size: int,
    version: int = 1,
    chunk_size: int = CHUNK_SIZE,
) -> bytes:
    """Canonical UTF-8 JSON: sorted keys, no spaces, no trailing newline."""
    manifest = {
        "version": version,
        "chunk_size": chunk_size,
        "size": size,
        "chunks": chunks,
    }
    return json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def manifest_for_data(data: bytes) -> tuple[bytes, list[bytes]]:
    """Return canonical manifest bytes and the ordered raw chunks."""
    parts = chunk(data)
    cids = [cid_for(part) for part in parts]
    return serialize_manifest(cids, len(data)), parts


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidManifest("duplicate key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise InvalidManifest(f"invalid JSON constant: {value}")


def parse_manifest(
    raw: bytes,
    *,
    max_bytes: int = MAX_MANIFEST_BYTES,
    max_chunks: int = MAX_MANIFEST_CHUNKS,
    chunk_size: int = CHUNK_SIZE,
) -> dict:
    """Accept only canonical, structurally consistent manifests."""
    if not isinstance(raw, bytes) or len(raw) > max_bytes:
        raise InvalidManifest("manifest exceeds size limit")
    try:
        text = raw.decode("utf-8")
        manifest = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InvalidManifest("invalid manifest JSON") from exc
    if not isinstance(manifest, dict) or tuple(sorted(manifest)) != MANIFEST_KEYS:
        raise InvalidManifest("unexpected manifest keys")
    version = manifest["version"]
    declared_chunk_size = manifest["chunk_size"]
    size = manifest["size"]
    cids = manifest["chunks"]
    if type(version) is not int or version != 1:
        raise InvalidManifest("unsupported version")
    if type(declared_chunk_size) is not int or declared_chunk_size != chunk_size:
        raise InvalidManifest("unsupported chunk size")
    if type(size) is not int or size < 0:
        raise InvalidManifest("invalid size")
    if not isinstance(cids, list) or len(cids) > max_chunks:
        raise InvalidManifest("too many chunks")
    if any(not isinstance(item, str) or CID_RE.fullmatch(item) is None for item in cids):
        raise InvalidManifest("invalid chunk CID")
    expected = (size + chunk_size - 1) // chunk_size
    if len(cids) != expected:
        raise InvalidManifest("chunk count contradicts size")
    canonical = serialize_manifest(cids, size, version, declared_chunk_size)
    if canonical != raw:
        raise InvalidManifest("non-canonical manifest bytes")
    return manifest


def expected_chunk_lengths(manifest: Mapping[str, object]) -> list[int]:
    """Length of every chunk position, including repeated CIDs."""
    size = int(manifest["size"])
    chunk_size = int(manifest["chunk_size"])
    full, remainder = divmod(size, chunk_size)
    lengths = [chunk_size] * full
    if remainder:
        lengths.append(remainder)
    return lengths


def assemble(
    manifest: Mapping[str, object],
    blocks: Mapping[str, bytes],
) -> bytes:
    """Join blocks in manifest order, verifying each CID and length."""
    lengths = expected_chunk_lengths(manifest)
    parts: list[bytes] = []
    for cid, length in zip(manifest["chunks"], lengths):
        block = blocks.get(cid)
        if block is None or len(block) != length:
            raise InvalidBlock(f"missing or wrongly sized block {cid}")
        if cid_for(block) != cid:
            raise InvalidBlock(f"block hash mismatch for {cid}")
        parts.append(block)
    result = b"".join(parts)
    if len(result) != manifest["size"]:
        raise InvalidBlock("assembled size mismatch")
    return result
