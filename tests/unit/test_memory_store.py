"""Contract tests for the test-only MemoryStore."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from ipfs_node.content import cid_for, serialize_manifest
from ipfs_node.storage_errors import (
    ConflictObject,
    CorruptObject,
    MissingObject,
    StorageUnavailable,
)
from support.memory_store import MemoryStore


def test_roundtrip_and_missing_and_corrupt() -> None:
    store = MemoryStore()
    data = b"payload" * 100
    cid = store.write_block(data)
    assert cid == cid_for(data)
    assert store.read_block(cid) == data
    with pytest.raises(MissingObject):
        store.read_block("a" * 64)
    store.corrupt_block(cid, b"tampered")
    with pytest.raises(CorruptObject):
        store.read_block(cid)


def test_manifest_roundtrip_and_corruption() -> None:
    store = MemoryStore()
    raw = serialize_manifest([], 0)
    cid = store.write_manifest(raw)
    assert store.read_manifest(cid) == raw
    store.manifests[cid] = raw + b" "
    with pytest.raises(CorruptObject):
        store.read_manifest(cid)


def test_accept_manifest_is_atomic_and_checks_every_position() -> None:
    store = MemoryStore()
    first = b"A" * 262_144
    second = b"B" * 5
    raw = serialize_manifest([cid_for(first), cid_for(second)], 262_149)
    store.write_block(first)
    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)
    assert store.manifests == {}
    store.write_block(second)
    assert store.accept_manifest(raw) == cid_for(raw)
    assert store.read_manifest(cid_for(raw)) == raw


def test_accept_manifest_rejects_wrong_length_and_corruption() -> None:
    store = MemoryStore()
    short = b"short"
    store.write_block(short)
    raw = serialize_manifest([cid_for(short)], 262144)
    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)

    store = MemoryStore()
    data = b"x" * 10
    cid = store.write_block(data)
    store.corrupt_block(cid, b"y" * 10)
    raw = serialize_manifest([cid], 262_144)
    with pytest.raises(ConflictObject):
        store.accept_manifest(raw)


def test_repeated_cids_are_allowed_in_manifest_order() -> None:
    store = MemoryStore()
    part = b"Z" * 262_144
    store.write_block(part)
    raw = serialize_manifest([cid_for(part), cid_for(part)], 524_288)
    assert store.accept_manifest(raw) == cid_for(raw)


def test_concurrent_identical_writes_leave_one_valid_row() -> None:
    store = MemoryStore()
    data = b"same" * 1000
    with ThreadPoolExecutor(max_workers=8) as pool:
        cids = list(pool.map(lambda _: store.write_block(data), range(20)))
    assert len(set(cids)) == 1
    assert len(store.blocks) == 1
    assert store.read_block(cids[0]) == data


def test_unavailable_and_closed_store_reject_operations() -> None:
    store = MemoryStore()
    store.available = False
    with pytest.raises(StorageUnavailable):
        store.health()
    with pytest.raises(StorageUnavailable):
        store.write_block(b"data")
    store.available = True
    store.close()
    with pytest.raises(StorageUnavailable):
        store.read_block("a" * 64)
