"""Pure SQL construction/audit helpers restricted to generated acceptance data."""

import hashlib
import re

TABLES = frozenset({"blocks", "manifests"})


def require_target(service: str, table: str, cid: str) -> None:
    if service not in ("node1", "node2") or table not in TABLES:
        raise ValueError("not a node object table")
    if re.fullmatch(r"[0-9a-f]{64}", cid) is None:
        raise ValueError("not a CID")


def object_rows_sql(service: str, table: str, cids: list[str]) -> str:
    for cid in cids:
        require_target(service, table, cid)
    if not cids:
        raise ValueError("empty audit selection")
    selection = ",".join(f"'{cid}'" for cid in cids)
    return (
        "SELECT coalesce(json_agg(json_build_object("
        "'cid', cid, 'data', encode(data, 'hex')) ORDER BY cid), '[]'::json) "
        f"FROM ipfs.{table} WHERE cid IN ({selection});"
    )


def mutate_object_sql(service: str, table: str, cid: str, data: bytes | None) -> str:
    require_target(service, table, cid)
    if data is None:
        return f"DELETE FROM ipfs.{table} WHERE cid='{cid}';"
    return (
        f"INSERT INTO ipfs.{table}(cid,data) VALUES ('{cid}',decode('{data.hex()}','hex')) "
        "ON CONFLICT(cid) DO UPDATE SET data=EXCLUDED.data;"
    )


def verify_rows(rows: list[dict], expected: dict[str, bytes]) -> None:
    assert len(rows) == len(expected), "missing or duplicated object"
    seen = set()
    for row in rows:
        cid = row["cid"]
        assert cid not in seen and cid in expected, "duplicated or unexpected CID"
        seen.add(cid)
        data = bytes.fromhex(row["data"])
        assert data == expected[cid], "stored bytes differ from original"
        assert hashlib.sha256(data).hexdigest() == cid, "stored hash differs from CID"
