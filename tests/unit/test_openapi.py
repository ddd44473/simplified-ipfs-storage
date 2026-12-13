"""Validate schemas, not merely whether the documentation pages exist."""

import pytest
from fastapi.testclient import TestClient

from ipfs_node.app import create_app
from ipfs_node.settings import NodeSettings
from support.memory_store import MemoryStore
from uploader.app import create_app as create_uploader


def test_node_openapi_describes_bodies_types_and_statuses(tmp_path):
    app = create_app(NodeSettings(peer_url=None), store=MemoryStore())
    with TestClient(app) as client:
        paths = client.get("/openapi.json").json()["paths"]
    upload = paths["/files"]["put"]
    body = upload["requestBody"]
    assert body["required"] is True
    multipart = body["content"]["multipart/form-data"]["schema"]
    assert multipart["required"] == ["file"]
    assert multipart["additionalProperties"] is False
    assert multipart["properties"]["file"] == {"type": "string", "format": "binary"}
    result = upload["responses"]["200"]["content"]["application/json"]["schema"]
    assert result["required"] == ["cid"]
    assert result["properties"]["cid"]["pattern"] == "^[0-9a-f]{64}$"
    for path in ("/files/{cid}", "/blocks/{cid}", "/internal/blocks/{cid}"):
        content = paths[path]["get"]["responses"]["200"]["content"]
        assert set(content) == {"application/octet-stream"}
        assert content["application/octet-stream"]["schema"]["format"] == "binary"
    for kind, media in (("blocks", "application/octet-stream"), ("manifests", "application/json")):
        operation = paths[f"/internal/{kind}/{{cid}}"]["put"]
        assert set(operation["requestBody"]["content"]) == {media}
        assert "204" in operation["responses"] and "200" not in operation["responses"]
        assert "content" not in operation["responses"]["204"]
    for path in ("/manifests/{cid}", "/internal/manifests/{cid}"):
        manifest = paths[path]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        assert set(manifest["required"]) == {"chunk_size", "chunks", "size", "version"}
        assert manifest["properties"]["chunks"]["maxItems"] == 32


@pytest.mark.parametrize("service", ["node", "uploader"])
def test_openapi_errors_match_actual_shared_envelope(tmp_path, service):
    app = (create_app(NodeSettings(peer_url=None), store=MemoryStore())
           if service == "node" else create_uploader())
    with TestClient(app) as client:
        schema = client.get("/openapi.json").json()
        for item in schema["paths"].values():
            for operation in item.values():
                for status in (404, 405, 408, 409, 413, 422, 500, 502, 503, 504):
                    error = operation["responses"][str(status)]["content"]["application/json"]["schema"]
                    assert error["required"] == ["error"]
                    assert error["properties"]["error"]["required"] == ["code", "message"]
        assert "HTTPValidationError" not in schema.get("components", {}).get("schemas", {})
        if service == "uploader":
            operation = schema["paths"]["/uploads"]["post"]
            assert "application/json" in operation["requestBody"]["content"]
            result = operation["responses"]["200"]["content"]["application/json"]["schema"]
            assert set(result["required"]) == {"cid", "seed", "size", "sha256"}
