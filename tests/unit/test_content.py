"""Unit tests for chunking, identifiers, manifests and assembly (R03, R05, R07, R15)."""

from __future__ import annotations

import hashlib
import json

import pytest

from ipfs_node.content import (
    InvalidManifest,
    assemble,
    cid_for,
    chunk,
    expected_chunk_lengths,
    manifest_for_data,
    parse_manifest,
    serialize_manifest,
)
from ipfs_node.settings import CHUNK_SIZE

EMPTY_CID = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HELLO_CID = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


@pytest.mark.parametrize(
    ("size", "expected"),
    [
        (0, []),
        (1, [1]),
        (CHUNK_SIZE - 1, [CHUNK_SIZE - 1]),
        (CHUNK_SIZE, [CHUNK_SIZE]),
        (CHUNK_SIZE + 1, [CHUNK_SIZE, 1]),
        (CHUNK_SIZE + 36864, [CHUNK_SIZE, 36864]),
        (300 * 1024, [CHUNK_SIZE, 45056]),
        (2 * CHUNK_SIZE, [CHUNK_SIZE, CHUNK_SIZE]),
    ],
)
def test_chunk_boundaries(size: int, expected: list[int]) -> None:
    data = bytes(i % 251 for i in range(size))
    parts = chunk(data)
    assert [len(part) for part in parts] == expected
    assert b"".join(parts) == data


def test_known_control_hashes() -> None:
    assert cid_for(b"") == EMPTY_CID
    assert cid_for(b"hello") == HELLO_CID
    assert cid_for(b"hello") == hashlib.sha256(b"hello").hexdigest()
    assert len(cid_for(b"x")) == 64
    assert cid_for(b"x") == cid_for(b"x").lower()


def test_one_changed_byte_changes_chunk_and_file_cid() -> None:
    first = bytes(range(256)) * 1100  # 281600 bytes, two chunks
    second = bytearray(first)
    second[CHUNK_SIZE + 7] ^= 0xFF
    first_raw, _ = manifest_for_data(first)
    second_raw, _ = manifest_for_data(bytes(second))
    assert cid_for(chunk(first)[1]) != cid_for(chunk(second)[1])
    assert cid_for(chunk(first)[0]) == cid_for(chunk(second)[0])
    assert cid_for(first_raw) != cid_for(second_raw)


def test_canonical_manifest_bytes_and_repeated_cids() -> None:
    block = b"abc"
    cid = cid_for(block)
    size = 2 * CHUNK_SIZE
    raw = serialize_manifest([cid, cid], size)
    assert raw == (
        b'{"chunk_size":262144,"chunks":["' + cid.encode() + b'","' + cid.encode() + b'"],"size":524288,"version":1}'
    )
    assert raw == serialize_manifest([cid, cid], size)
    assert not raw.endswith(b"\n")
    assert list(json.loads(raw)) == ["chunk_size", "chunks", "size", "version"]
    manifest = parse_manifest(raw)
    assert manifest["chunks"] == [cid, cid]


def test_empty_file_manifest() -> None:
    raw, parts = manifest_for_data(b"")
    assert parts == []
    assert parse_manifest(raw)["size"] == 0
    assert parse_manifest(raw)["chunks"] == []
    assert expected_chunk_lengths(parse_manifest(raw)) == []


@pytest.mark.parametrize("bytes_count", [16 * 1024 + 1])
def test_manifest_byte_limit(bytes_count: int) -> None:
    cids = [cid_for(b"x")] * 32
    raw = serialize_manifest(cids, 32)
    assert len(raw) < bytes_count
    with pytest.raises(InvalidManifest):
        parse_manifest(raw + b" " * (bytes_count - len(raw)))


def test_too_many_positions_rejected() -> None:
    raw = serialize_manifest([cid_for(b"x")] * 33, 33)
    with pytest.raises(InvalidManifest):
        parse_manifest(raw)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"chunk_size":262144,"chunks":[],"size":0,"version":1,"extra":1}',
        b'{"chunk_size":262144,"chunk_size":262144,"chunks":[],"size":0,"version":1}',
        b'{"chunk_size":"262144","chunks":[],"size":0,"version":1}',
        b'{"chunk_size":262144,"chunks":[],"size":true,"version":1}',
        b'{"chunk_size":262144,"chunks":[],"size":1.5,"version":1}',
        b'{"chunk_size":262144,"chunks":[],"size":-1,"version":1}',
        b'{"chunk_size":262144,"chunks":[],"size":262145,"version":1}',
        b'{"chunk_size":262144,"chunks":["' + HELLO_CID.encode() + b'"],"size":262145,"version":1}',
        b'{"chunks":[],"chunk_size":262144,"size":0,"version":1}',
        b'{"chunk_size":262144,"chunks":[],"size":0,"version":1}\n',
        b'{ "chunk_size":262144,"chunks":[],"size":0,"version":1}',
        b'{"chunk_size":262144,"chunks":[],"size":NaN,"version":1}',
    ],
)
def test_strict_manifest_rejections(raw: bytes) -> None:
    with pytest.raises(InvalidManifest):
        parse_manifest(raw)


def test_assembly_with_repeats_and_short_chunk() -> None:
    data = bytes(i % 251 for i in range(CHUNK_SIZE + 17))
    raw, parts = manifest_for_data(data)
    manifest = parse_manifest(raw)
    blocks = {cid_for(part): part for part in parts}
    assert assemble(manifest, blocks) == data


def test_assembly_rejects_corrupt_block_without_partial_result() -> None:
    first = b"A" * CHUNK_SIZE
    last = b"B" * 5
    raw = serialize_manifest([cid_for(first), cid_for(last)], CHUNK_SIZE + 5)
    damaged = bytearray(last)
    damaged[0] = 0x00
    blocks = {cid_for(first): first, cid_for(last): bytes(damaged)}
    with pytest.raises(Exception):
        assemble(parse_manifest(raw), blocks)


def test_manifest_huge_integer_is_domain_error() -> None:
    raw = b'{"chunk_size":262144,"chunks":[],"size":' + b"9" * 5000 + b',"version":1}'
    with pytest.raises(InvalidManifest):
        parse_manifest(raw)


def test_assembly_with_actual_repeated_cid_and_short_last_chunk() -> None:
    full = b"A" * CHUNK_SIZE
    last = b"last"
    full_cid, last_cid = cid_for(full), cid_for(last)
    raw = serialize_manifest([full_cid, full_cid, last_cid], 2 * CHUNK_SIZE + len(last))
    manifest = parse_manifest(raw)
    assert manifest["chunks"] == [full_cid, full_cid, last_cid]
    assert assemble(manifest, {full_cid: full, last_cid: last}) == full + full + last
