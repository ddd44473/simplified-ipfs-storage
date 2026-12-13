"""Start the five-service PostgreSQL stack on fresh volumes and HTTP ports.

Build the application image first.
This runner never builds or pulls, preserves volumes, and uses no fault service.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import sys
import tempfile
import uuid
from pathlib import Path

from postgres_stand import ROOT, Stand, create_secret_files
from run_group3_storage import assert_no_secrets, project_volumes

sys.path.insert(0, str(ROOT / "src"))
from ipfs_node.content import cid_for, manifest_for_data
from uploader.generate import generate_ppm


def main() -> None:
    artifacts = Path(tempfile.mkdtemp(prefix="ipfs-g5-"))
    project = "ipfs-g5-" + uuid.uuid4().hex[:12]
    secret_dir = artifacts / "secrets"
    values = list(create_secret_files(secret_dir).values())
    base = Stand(project=project, secrets_dir=secret_dir, artifacts=artifacts,
                 compose_files=[ROOT / "compose.yaml"])
    config = base.config()
    assert set(config["services"]) == {"node1", "node2", "uploader", "postgres1", "postgres2"}
    for i in (1, 2):
        node = config["services"][f"node{i}"]
        db = config["services"][f"postgres{i}"]
        assert node["environment"]["IPFS_PEER"] == f"http://node{3-i}:8000"
        assert node["environment"]["IPFS_DB_HOST"] == f"postgres{i}"
        assert node["environment"]["IPFS_DB_USER"] == f"ipfs_node{i}"
        assert "IPFS_DATA_DIR" not in node["environment"]
        assert len(node["secrets"]) == 1
        assert node["secrets"][0]["source"] == f"postgres{i}_app_password"
        assert node["depends_on"][f"postgres{i}"]["condition"] == "service_healthy"
        assert not db.get("ports")
    assert config["services"]["uploader"]["environment"]["IPFS_NODE_URL"] == "http://node1:8000"
    for name in ("node1", "node2", "uploader"):
        service = config["services"][name]
        assert service["image"] == "simplified-ipfs-storage:0.1.0"
        assert service["ports"][0]["published"] == str({"node1":8001,"node2":8002,"uploader":8003}[name])
        service["ports"][0]["published"] = "0"
        service.pop("build", None)
    for service in config["services"].values():
        assert service["restart"] == "no"
        service["pull_policy"] = "never"
    for volume in config["volumes"].values():
        volume.pop("name", None)
    for network in config.get("networks", {}).values():
        network.pop("name", None)
    path = artifacts / "compose.json"
    path.write_text(json.dumps(config, indent=2))
    stand = Stand(project=project, secrets_dir=secret_dir, artifacts=artifacts, compose_files=[path])
    results = {"project": project}
    print(f"Project: {project}; artifacts: {artifacts}", flush=True)
    success = False
    try:
        stand.compose("up", "-d", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "180")
        info = stand.inspect("node1", "node2", "uploader", "postgres1", "postgres2")
        results["application_image"] = info[0]["Image"]
        assert len({c["Image"] for c in info[:3]}) == 1
        db_volumes = [next(m["Name"] for m in c["Mounts"] if m["Type"] == "volume") for c in info[3:]]
        assert len(set(db_volumes)) == 2 and all(v.startswith(project) for v in db_volumes)
        assert all(not c["HostConfig"]["PortBindings"] for c in info[3:])
        for c in info[:2]:
            assert not any(m["Type"] == "volume" for m in c["Mounts"])
        ports = {}
        for name in ("node1", "node2", "uploader"):
            address = stand.compose("port", name, "8000").stdout.strip()
            host, port = address.rsplit(":", 1)
            assert host == "127.0.0.1" and int(port) not in (8001, 8002, 8003)
            ports[name] = int(port)
            top = stand.command(["docker", "top", stand.container(name)]).stdout
            assert len([line for line in top.splitlines()[1:] if "uvicorn" in line and "app:create_app" in line]) == 1

        def request(service, method, path, body=b"", headers=None):
            connection = http.client.HTTPConnection("127.0.0.1", ports[service], timeout=70)
            try:
                connection.request(method, path, body, headers or {})
                response = connection.getresponse()
                content = response.read()
                assert_no_secrets(content.decode(errors="replace"), values, "HTTP")
                return response.status, content
            finally:
                connection.close()

        docs = {}
        for name in ports:
            docs[name] = {}
            for endpoint in ("/health", "/docs", "/openapi.json"):
                status, content = request(name, "GET", endpoint)
                assert status == 200
                docs[name][endpoint] = status
                if endpoint == "/openapi.json":
                    assert "paths" in json.loads(content)

        data = bytes(range(251)) * 2200
        (artifacts / "original.bin").write_bytes(data)
        multipart = (b'--smoke\r\nContent-Disposition: form-data; name="file"; filename="original.bin"\r\n'
                     b"Content-Type: application/octet-stream\r\n\r\n" + data + b"\r\n--smoke--\r\n")
        status, content = request("node1", "PUT", "/files", multipart,
                                  {"Content-Type": "multipart/form-data; boundary=smoke"})
        assert status == 200, (status, content)
        uploaded = json.loads(content)
        assert uploaded["cid"] == cid_for(manifest_for_data(data)[0])
        for name in ("node1", "node2"):
            status, received = request(name, "GET", "/files/" + uploaded["cid"])
            (artifacts / f"downloaded-{name}.bin").write_bytes(received)
            assert status == 200 and received == data
        status, content = request("uploader", "POST", "/uploads", b'{"seed":42}',
                                  {"Content-Type": "application/json"})
        assert status == 200, (status, content)
        generated = json.loads(content)
        expected = generate_ppm(42)
        assert generated["size"] == len(expected)
        assert generated["sha256"] == hashlib.sha256(expected).hexdigest()
        status, downloaded = request("node2", "GET", "/files/" + generated["cid"])
        assert status == 200 and downloaded == expected
        results.update(ports=ports, volumes=db_volumes, docs=docs, upload=uploaded,
                       upload_status=200, downloaded_equal=True, uploader=generated,
                       uploader_status=200, uploader_download_equal=True, one_process_each=True)
        success = True
        print("GROUP5_SMOKE_OK", flush=True)
    finally:
        logs = stand.logs()
        assert_no_secrets(logs, values, "container logs")
        (artifacts / "compose.log").write_text(logs)
        (artifacts / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        if success:
            stand.compose("down")  # no -v: preserve all database volumes
        results["retained_volumes"] = project_volumes(project)
        (artifacts / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        print(f"Artifacts: {artifacts}; success={success}; volumes retained", flush=True)


if __name__ == "__main__":
    main()
