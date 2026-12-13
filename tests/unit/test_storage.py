"""Storage object guarantees; file-specific lifecycle replaced by SQL checks.

Real pre-commit/crash evidence: tests/integration/run_transaction_checks.py.
MemoryStore here is solely the autonomous application-contract double.
"""

from concurrent.futures import ThreadPoolExecutor

import pytest

from ipfs_node.content import cid_for, serialize_manifest
from ipfs_node.storage_errors import CorruptObject, MissingObject
from support.memory_store import MemoryStore


def test_block_roundtrip_and_integrity():
    store = MemoryStore()
    data = b"block payload" * 100
    cid = store.write_block(data)
    assert cid == cid_for(data)
    assert store.read_block(cid) == data
    store.blocks[cid] = b"tampered"
    with pytest.raises(CorruptObject):
        store.read_block(cid)
    with pytest.raises(MissingObject):
        store.read_block("a" * 64)


def test_manifest_roundtrip_and_corruption():
    store = MemoryStore()
    raw = serialize_manifest([], 0)
    cid = store.write_manifest(raw)
    assert store.read_manifest(cid) == raw
    store.manifests[cid] = raw + b" "
    with pytest.raises(CorruptObject):
        store.read_manifest(cid)


def test_concurrent_identical_cid_publishes_one_valid_object():
    store = MemoryStore()
    data = b"same bytes" * 1000
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(lambda _: store.write_block(data), range(32)))
    assert len(set(results)) == 1
    assert store.read_block(results[0]) == data
    assert len(store.blocks) == 1
