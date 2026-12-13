"""One-command acceptance checks, using unique Compose projects and preserved data.

Run with the project's Python environment:
    python tests/integration/run_acceptance.py --scenario startup
    python tests/integration/run_acceptance.py --scenario failure
    python tests/integration/run_acceptance.py --scenario all
"""

from __future__ import annotations

import argparse
import os
import concurrent.futures
import hashlib
import http.client
import json
import random
import re
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "integration"))
from postgres_stand import Stand, create_secret_files
from acceptance_sql import mutate_object_sql, object_rows_sql, verify_rows
from group7_checks import Group7Checks
from group8_checks import Group8Checks
from ipfs_node.content import cid_for, manifest_for_data, serialize_manifest
from uploader.generate import generate_ppm


def require_stopped(state: dict) -> None:
    """Never download the replica unless Docker confirms a real stopped node."""
    assert state["Running"] is False and state["Status"] == "exited", state


def require_locked_versions(versions: dict[str, str], locked: dict[str, str]) -> None:
    """Distribution metadata may spell the same package with underscores."""
    def normalized(name: str) -> str:
        return re.sub(r"[-_.]+", "-", name).lower()
    expected = {normalized(name): version for name, version in locked.items()}
    assert all(expected.get(normalized(name)) == version for name, version in versions.items()), versions


def use_saved_image(config: dict, image: str) -> None:
    """Use only the selected local image, including the test fault service."""
    for name, service in config["services"].items():
        if name.startswith("postgres"):
            service["pull_policy"] = "never"
            continue
        service.pop("build", None)
        service["image"] = image
        service["pull_policy"] = "never"


class Run(Group8Checks, Group7Checks):
    def __init__(self, saved_image: str | None = None, expected_image_id: str | None = None,
                 *, profile: str = "normal") -> None:
        if bool(saved_image) != bool(expected_image_id):
            raise ValueError("saved image and expected full image ID must be provided together")
        self.saved_image = saved_image
        self.expected_image_id = expected_image_id
        self.project = "ipfs-check-" + uuid.uuid4().hex[:12]
        base = Path(tempfile.gettempdir())
        self.artifacts = Path(tempfile.mkdtemp(prefix=self.project + "-", dir=base))
        self.config = self.artifacts / "compose.json"
        self.results: list[dict] = []
        self.urls: dict[str, int] = {}
        self.prefix = ["docker", "compose", "-p", self.project, "-f", str(self.config)]
        self.env = os.environ.copy()
        self.secret_values: list[str] = []
        if profile not in ("normal", "runtime", "w1", "w3"):
            raise ValueError("unknown runtime test profile")
        self.profile = profile
        self.http_services = ("node1", "node2", "fault") if profile == "w1" else (
            "node1", "node2", "uploader", "fault")

    def command(self, args: list[str], *, check: bool = True) -> str:
        result = subprocess.run(args, cwd=ROOT, env=self.env, text=True, capture_output=True)
        with (self.artifacts / "commands.log").open("a") as log:
            log.write(json.dumps(args) + "\n" + result.stdout + result.stderr)
        if check and result.returncode:
            raise RuntimeError(f"command failed: {args}; see {self.artifacts}/commands.log")
        return result.stdout.strip()

    def compose(self, *args: str, check: bool = True) -> str:
        return self.command(self.prefix + list(args), check=check)

    def verify_saved_image(self) -> None:
        if self.saved_image:
            actual = self.command(["docker", "image", "inspect", self.saved_image, "--format", "{{.Id}}"])
            if actual != self.expected_image_id:
                raise RuntimeError("Saved image identity changed; refusing to build, pull or run another image")
            self.record("saved_image", tag=self.saved_image, image_id=actual)

    def start(self) -> None:
        self.verify_saved_image()
        secret_dir = self.artifacts / "secrets"
        self.secret_values = list(create_secret_files(secret_dir).values())
        self.env["IPFS_SECRETS_DIR"] = str(secret_dir)
        config = json.loads(self.command(["docker", "compose", "config", "--format", "json"]))
        config["name"] = self.project
        for name, service in config["services"].items():
            if name in ("node1", "node2", "uploader"):
                service["ports"] = [{"target": 8000, "published": "0", "host_ip": "127.0.0.1"}]
            else:
                assert not service.get("ports"), "database ports must not be published"
        for volume in config["volumes"].values():
            volume.pop("name", None)
        for network in config.get("networks", {}).values():
            network.pop("name", None)
        for name in ("node1", "node2"):
            service = config["services"][name]
            # This runner verifies the original IPFS_PEER/fault-proxy contract.
            service["environment"].pop("IPFS_SELF_URL", None)
            service["environment"].pop("IPFS_REGISTRY_URL", None)
            service["environment"].update({
                "PYTHONPATH": "/checks:/app/src", "IPFS_TEST_AUDIT": "1",
                "IPFS_TEST_AUDIT_PATH": "/tmp/ipfs-test-audit.json",
            })
            if self.profile != "normal":
                service["environment"]["IPFS_TEST_RUNTIME"] = "1"
            service.setdefault("volumes", []).append({"type": "bind", "source": str(ROOT / "tests/integration"),
                                       "target": "/checks", "read_only": True})
        config["services"]["node1"]["environment"]["IPFS_PEER"] = "http://fault:8000"
        config["services"]["uploader"]["environment"]["IPFS_NODE_URL"] = "http://fault:8000"
        config["services"]["fault"] = {
            "image": config["services"]["node1"]["image"], "entrypoint": ["python", "/checks/fault_peer.py"],
            "volumes": [{"type": "bind", "source": str(ROOT / "tests/integration"), "target": "/checks", "read_only": True}],
            "ports": [{"target": 8000, "published": "0", "host_ip": "127.0.0.1"}], "restart": "no",
        }
        if self.profile == "w1":
            config["services"]["node1"]["healthcheck"] = {"disable": True}
        if self.profile == "w3":
            config["services"]["node1"]["environment"].update({
                "IPFS_DB_HOST": "fault", "IPFS_DB_PORT": "15432",
                "IPFS_DB_SSLMODE": "disable", "PGGSSENCMODE": "disable",
            })
            config["services"]["fault"].update({
                "environment": {"IPFS_TEST_COMMIT_RELAY": "1"},
                "depends_on": {"postgres1": {"condition": "service_healthy"}},
                "healthcheck": {
                    "test": ["CMD", "python", "-c",
                             "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=2).read()"],
                    "interval": "2s", "timeout": "3s", "retries": 10,
                },
            })
            config["services"]["node1"]["depends_on"]["fault"] = {"condition": "service_healthy"}
        if self.saved_image:
            use_saved_image(config, self.saved_image)
        self.config.write_text(json.dumps(config, indent=2))
        self.compose("config", "--quiet")
        image_flags = ["--no-build", "--pull", "never"] if self.saved_image else ["--build"]
        selected = ("postgres1", "postgres2", "node1", "node2", "fault") if self.profile == "w1" else ()
        self.compose("up", *image_flags, "--wait", "--wait-timeout", "120", *selected)
        for service in self.http_services:
            host, port = self.compose("port", service, "8000").rsplit(":", 1)
            assert host == "127.0.0.1" and int(port) not in (8001, 8002, 8003)
            self.urls[service] = int(port)
        assert len(set(self.urls.values())) == len(self.http_services)
        info = json.loads(self.command(["docker", "inspect", self.container("postgres1"), self.container("postgres2")]))
        volumes = [next(m["Name"] for m in c["Mounts"] if m["Type"] == "volume") for c in info]
        assert len(set(volumes)) == 2 and all(v.startswith(self.project) for v in volumes)
        self.record("isolation", project=self.project, ports=self.urls, volumes=volumes)
        self.compose("top")
        images = json.loads(self.command(["docker", "inspect", *[self.container(name) for name in self.http_services]]))
        assert len({container["Image"] for container in images}) == 1
        if self.saved_image:
            assert images[0]["Image"] == self.expected_image_id
        for service in (name for name in self.http_services if name != "fault"):
            top = self.command(["docker", "top", self.container(service)])
            # Healthcheck processes are transient; count application processes only.
            assert len([line for line in top.splitlines()[1:] if "uvicorn" in line and "app:create_app" in line]) == 1, top
        versions = json.loads(self.exec("node1", "import importlib.metadata as m,json; print(json.dumps({d.metadata['Name'].lower(): d.version for d in m.distributions()}))"))
        locked = {package["name"]: package["version"] for package in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
        require_locked_versions(versions, locked)
        self.record("deployment", image=images[0]["Image"], one_process_each=True, locked_versions=versions)
        self.sql_stand = Stand(project=self.project, secrets_dir=secret_dir,
                               artifacts=self.artifacts, compose_files=[self.config])
        for node in ("node1", "node2"):
            assert self.audit(node)["pid"] > 0, "test instrumentation did not start"

    def container(self, service: str) -> str:
        cid = self.compose("ps", "--all", "-q", service)
        assert cid, service
        return cid

    def request(self, service: str, method: str, path: str, body: bytes = b"", headers: dict | None = None,
                timeout: float = 75) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.urls[service], timeout=timeout)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()
        finally:
            connection.close()

    def control(self, rules: list[dict]) -> None:
        assert self.request("fault", "POST", "/control", json.dumps(rules).encode())[0] == 200

    def calls(self) -> list[dict]:
        return json.loads(self.request("fault", "GET", "/control")[2])

    def upload(self, service: str, data: bytes) -> tuple[int, dict, bytes]:
        body = b'--check\r\nContent-Disposition: form-data; name="file"; filename="original.bin"\r\nContent-Type: application/octet-stream\r\n\r\n' + data + b'\r\n--check--\r\n'
        return self.request(service, "PUT", "/files", body, {"Content-Type": "multipart/form-data; boundary=check"})

    def record(self, name: str, **facts: object) -> None:
        result = {"check": name, **facts}
        self.results.append(result)
        (self.artifacts / "results.json").write_text(json.dumps(self.results, indent=2))
        print(json.dumps(result), flush=True)

    def error(self, response: tuple, status: int, code: str) -> None:
        actual, _, body = response
        assert actual == status, (actual, status, body[:300])
        payload = json.loads(body)
        assert payload["error"]["code"] == code, payload
        assert isinstance(payload["error"]["message"], str)

    def exec(self, service: str, code: str) -> str:
        return self.compose("exec", "-T", service, "python", "-c", code)

    def sql(self, node: str, statement: str) -> str:
        """Only this run's isolated DB; SQL goes through exec/stdin, never argv."""
        assert node in ("node1", "node2")
        assert re.fullmatch(r"ipfs-check-[0-9a-f]{12}", self.project)
        service = "postgres" + node[-1]
        info = self.sql_stand.inspect(service)[0]
        assert info["Config"]["Labels"]["com.docker.compose.project"] == self.project
        volumes = [m["Name"] for m in info["Mounts"] if m["Type"] == "volume"]
        assert len(volumes) == 1 and volumes[0].startswith(self.project + "_")
        assert not info["HostConfig"]["PortBindings"]
        return self.sql_stand.admin_sql(service, "ipfs", statement)

    def rows(self, node: str, table: str, cids: list[str]) -> list[dict]:
        return json.loads(self.sql(node, object_rows_sql(node, table, cids)))

    def stored(self, node: str, table: str, cid: str) -> bytes | None:
        rows = self.rows(node, table, [cid])
        assert len(rows) <= 1, "duplicate CID"
        return bytes.fromhex(rows[0]["data"]) if rows else None

    def mutate(self, node: str, table: str, cid: str, data: bytes | None) -> None:
        self.sql(node, mutate_object_sql(node, table, cid, data))

    def count_objects(self, node: str) -> tuple[int, int]:
        return tuple(json.loads(self.sql(node,
            "SELECT json_build_array((SELECT count(*) FROM ipfs.blocks),"
            "(SELECT count(*) FROM ipfs.manifests));")))

    def audit_file(self, node: str, data: bytes) -> dict:
        raw, parts = manifest_for_data(data)
        expected = {cid_for(part): part for part in parts}
        verify_rows(self.rows(node, "manifests", [cid_for(raw)]), {cid_for(raw): raw})
        if expected:
            verify_rows(self.rows(node, "blocks", list(expected)), expected)
        return {"manifest": cid_for(raw), "positions": len(parts), "unique_blocks": len(expected),
                "sha256": hashlib.sha256(data).hexdigest(), "exact_bytes": True, "one_row_per_cid": True}

    def audit(self, node: str) -> dict:
        return json.loads(self.exec(node,
            "from pathlib import Path; print(Path('/tmp/ipfs-test-audit.json').read_text())"))

    def no_transactions(self, node: str) -> None:
        role = "ipfs_node" + node[-1]
        count = int(self.sql(node, "SELECT count(*) FROM pg_stat_activity "
                            f"WHERE usename='{role}' AND xact_start IS NOT NULL;"))
        assert count == 0, "application retained a transaction during HTTP wait"

    def copies(self) -> None:
        part = bytes(range(256)) * 1024
        data = part + part + b"last-position"
        (self.artifacts / "copies-original.bin").write_bytes(data)
        response = self.upload("node1", data)
        assert response[0] == 200
        facts = {node: self.audit_file(node, data) for node in ("node1", "node2")}
        assert facts["node1"]["positions"] == 3 and facts["node1"]["unique_blocks"] == 2
        assert json.loads(response[2])["cid"] == facts["node1"]["manifest"]
        events = self.audit("node1")["http_attempts"]
        assert events and all(e["leases"] == 0 for e in events)
        assert self.audit("node1")["max_leases"] > 0
        self.record("two_independent_copies", nodes=facts, upload_only="node1")

    def ready(self, service: str) -> None:
        # Docker may assign a different ephemeral host port on start/restart.
        self.urls[service] = int(self.compose("port", service, "8000").rsplit(":", 1)[1])
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if self.request(service, "GET", "/health", timeout=2)[0] == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        raise AssertionError(f"{service} not ready")

    def failure(self) -> None:
        data = random.Random(42).randbytes(3 * 262144 + 123)
        (self.artifacts / "original.bin").write_bytes(data)
        node1 = self.container("node1")
        status, _, body = self.upload("node1", data)
        assert status == 200, body
        cid = json.loads(body)["cid"]
        # No request to node2 and no replication preparation after the upload.
        self.command(["docker", "stop", node1])
        state = json.loads(self.command(["docker", "inspect", node1]))[0]["State"]
        require_stopped(state)
        status, _, recovered = self.request("node2", "GET", f"/files/{cid}")
        (self.artifacts / "recovered.bin").write_bytes(recovered)
        assert status == 200 and recovered == data
        self.record("failure", cid=cid, size=len(data), node1_state=state["Status"],
                    running=state["Running"], bytes_equal=True, no_replica_preparation=True)
        self.compose("start", "node1")
        self.ready("node1")

    def uploader(self) -> None:
        data = generate_ppm(42)
        response = self.request("uploader", "POST", "/uploads", b'{"seed":42}', {"Content-Type": "application/json"})
        assert response[0] == 200, response
        payload = json.loads(response[2])
        downloaded = self.request("node1", "GET", "/files/" + payload["cid"])
        assert downloaded[0] == 200 and downloaded[2] == data
        assert payload["size"] == len(data) and payload["sha256"] == hashlib.sha256(data).hexdigest()
        self.record("uploader", **payload, bytes_equal=True)

    def boundaries(self) -> None:
        data = random.Random(8).randbytes(8 * 1024 * 1024)
        status, _, uploaded = self.upload("node1", data)
        assert status == 200
        cid = json.loads(uploaded)["cid"]
        response = self.request("node2", "GET", "/files/" + cid)
        assert response[0] == 200 and response[2] == data
        rejected = data + b"x"
        rejected_cid = cid_for(manifest_for_data(rejected)[0])
        self.error(self.upload("node1", rejected), 413, "too_large")
        assert self.stored("node1", "manifests", rejected_cid) is None
        before = self.count_objects("node1")
        multipart_oversize = b"x" * (8 * 1024 * 1024 + 64 * 1024 + 1)
        self.error(self.request("node1", "PUT", "/files", multipart_oversize,
                                {"Content-Type": "multipart/form-data; boundary=invalid"}), 413, "too_large")
        assert self.count_objects("node1") == before
        for folder, limit in (("blocks", 262144), ("manifests", 16384)):
            raw = b"x" * (limit + 1)
            self.error(self.request("node1", "PUT", f"/internal/{folder}/{cid_for(raw)}", raw), 413, "too_large")
            assert self.stored("node1", folder, cid_for(raw)) is None
            self.control([{"path": "/internal/" + folder, "status": 200, "size": limit + 1}])
            response = self.request("node1", "GET", f"/{folder}/{'e' * 64}")
            self.error(response, 502, "bad_gateway")
            assert len(self.calls()) == 1
            assert self.stored("node1", folder, "e" * 64) is None
            assert self.calls()[0]["response_bytes"] == limit + 1
        self.control([])
        self.record("boundaries", file_accept=8388608, file_reject=8388609, internal_limits=[262144, 16384],
                    oversized_peer_status=502, downloaded_bytes=len(data),
                    invalid_rows_absent=True, peer_sent_bytes=[262145, 16385],
                    multipart_reject_bytes=len(multipart_oversize))

    def concurrent(self) -> None:
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            for same in (False, True):
                data1 = random.Random(50).randbytes(600000)
                data2 = data1 if same else random.Random(51).randbytes(600000)
                barrier = __import__("threading").Barrier(2)
                def send(service: str, data: bytes) -> tuple:
                    barrier.wait(timeout=5)
                    return self.upload(service, data)
                first = pool.submit(send, "node1", data1)
                second = pool.submit(send, "node2", data2)
                for future, original in ((first, data1), (second, data2)):
                    status, _, body = future.result(timeout=45)
                    assert status == 200, body
                    cid = json.loads(body)["cid"]
                    for service in ("node1", "node2"):
                        status, _, downloaded = self.request(service, "GET", "/files/" + cid)
                        assert status == 200 and downloaded == original
                        self.audit_file(service, original)
                self.record("simultaneous_uploads_5.5", same=same, status=[200, 200], no_deadlock=True)
        # Hold two receive slots using actual incomplete HTTP bodies, not sleeps in app code.
        sockets = []
        try:
            for _ in range(2):
                sock = socket.create_connection(("127.0.0.1", self.urls["node1"]))
                sock.sendall(b"PUT /files HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nContent-Type: multipart/form-data; boundary=x\r\n\r\nx")
                sockets.append(sock)
            time.sleep(0.2)
            started = time.monotonic()
            response = self.request("node1", "GET", "/blocks/invalid")
            self.error(response, 503, "unavailable")
            assert response[1]["retry-after"] == "1" and time.monotonic() - started < 1
            data = b"internal-during-overload"
            cid = cid_for(data)
            assert self.request("node1", "PUT", "/internal/blocks/" + cid, data)[0] == 204
            assert self.request("node1", "GET", "/internal/blocks/" + cid)[2] == data
            for path in ("/health", "/docs", "/openapi.json"):
                assert self.request("node1", "GET", path)[0] == 200
        finally:
            for sock in sockets:
                sock.close()
        time.sleep(0.2)
        self.record("capacity", status=503, retry_after=1, internal_status=204, immediate=True)
        sockets = []
        try:
            for _ in range(4):
                sock = socket.create_connection(("127.0.0.1", self.urls["node1"]))
                sock.sendall(("PUT /internal/blocks/" + "a" * 64 + " HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx").encode())
                sockets.append(sock)
            time.sleep(0.2)
            response = self.request("node1", "GET", "/internal/blocks/invalid")
            self.error(response, 503, "unavailable")
            assert response[1]["retry-after"] == "1"
            assert self.request("node1", "GET", "/blocks/" + cid)[2] == data
            assert self.request("node1", "GET", "/docs")[0] == 200
            assert self.request("node1", "GET", "/openapi.json")[0] == 200
        finally:
            for sock in sockets:
                sock.close()
        time.sleep(0.2)
        self.record("internal_capacity", occupied=4, fifth_status=503, user_read_status=200)
        # A local publication must not wait on a lock held by network I/O.
        self.control([{"path": "/internal/blocks/", "method": "PUT", "hold": True}])
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            pending = pool.submit(self.upload, "node1", b"blocked-outgoing")
            deadline = time.monotonic() + 5
            while not self.calls() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert self.calls()
            try:
                state = self.audit("node1")
                assert state["leases"] == 0
                assert state["http_attempts"][-1]["leases"] == 0
                self.no_transactions("node1")
                assert not pending.done()
                data = b"local-while-peer-waits"
                assert self.request("node1", "PUT", "/internal/blocks/" + cid_for(data), data)[0] == 204
                assert not pending.done()
            finally:
                assert self.request("fault", "POST", "/release")[0] == 200
            assert pending.result(timeout=10)[0] == 200
        self.control([])
        data = b"only-on-node2"
        assert self.request("node2", "PUT", "/internal/blocks/" + cid_for(data), data)[0] == 204
        before = self.audit("node1")["http_attempts"]
        self.error(self.request("node1", "GET", "/internal/blocks/" + cid_for(data)), 404, "not_found")
        assert self.calls() == []
        after = self.audit("node1")["http_attempts"]
        assert before == after
        self.record("internal_no_cycle", outgoing_http_attempts=0, publication_while_network_waits=True,
                    db_leases_while_waiting=0, open_transactions_while_waiting=0)

    def recovery(self) -> None:
        data = random.Random(19).randbytes(300000)
        (self.artifacts / "recovery-original.bin").write_bytes(data)
        raw, parts = manifest_for_data(data)
        cid = cid_for(raw)
        block = cid_for(parts[-1])
        assert self.upload("node1", data)[0] == 200
        for folder, obj in (("blocks", block), ("manifests", cid)):
            for replacement in (None, b"corrupt"):
                expected = parts[-1] if folder == "blocks" else raw
                assert self.stored("node2", folder, obj) == expected
                self.mutate("node1", folder, obj, replacement)
                assert self.stored("node2", folder, obj) == expected
                response = self.request("node1", "GET", f"/{folder}/{obj}")
                assert response[0] == 200 and response[2] == expected
                assert self.stored("node1", folder, obj) == expected
                assert self.stored("node2", folder, obj) == expected
        self.record("physical_repair", independent_other_db=True, exact_sql_repair=True,
                    cases=["missing_block", "corrupt_block", "missing_manifest", "corrupt_manifest"])

        # A whole lazy read starts without a local manifest or any local chunk.
        self.mutate("node1", "manifests", cid, None)
        for part in parts:
            self.mutate("node1", "blocks", cid_for(part), None)
        before = len(self.audit("node1")["http_attempts"])
        other_before = self.audit("node2")["http_attempts"]
        response = self.request("node1", "GET", "/files/" + cid)
        assert response[0] == 200 and response[2] == data
        events = self.audit("node1")["http_attempts"][before:]
        assert [e["path"] for e in events] == ["/internal/manifests/" + cid] + [
            "/internal/blocks/" + cid_for(part) for part in parts]
        assert all(e["method"] == "GET" and e["leases"] == 0 for e in events)
        assert self.audit("node2")["http_attempts"] == other_before
        self.audit_file("node1", data)
        self.record("lazy_file", manifest_before_chunks=True, downloaded_bytes=len(response[2]),
                    cached_exact_sql=True, no_reverse_http=True)

        self.mutate("node1", "blocks", block, b"corrupt")
        self.control([{"path": "/internal/blocks/" + block, "status": 503}])
        self.error(self.request("node1", "GET", "/blocks/" + block), 503, "unavailable")
        assert len(self.calls()) == 3
        self.control([{"path": "/internal/blocks/" + block, "status": 200, "raw": "bad"}])
        self.error(self.request("node1", "GET", "/blocks/" + block), 502, "bad_gateway")
        assert len(self.calls()) == 1
        self.control([{"path": "/internal/blocks/" + block, "status": 404, "body": {"error": {"code": "not_found", "message": "missing"}}}])
        self.error(self.request("node1", "GET", "/files/" + cid), 500, "corrupt_data")
        self.control([])
        self.mutate("node2", "blocks", block, b"corrupt")
        response = self.request("node1", "GET", "/files/" + cid)
        self.error(response, 500, "corrupt_data")
        assert response[1]["content-type"].startswith("application/json") and response[2] != data
        self.record("corrupt_last_chunk", status=500, no_partial_200=True)
        assert self.upload("node1", data)[0] == 200
        # Fail replication only at the second block, then repeat the exact upload.
        self.control([{"path": "/internal/blocks/" + block, "method": "PUT", "status": 503}])
        self.mutate("node2", "blocks", block, None)
        peer_before = self.audit("node2")["http_attempts"]
        self.error(self.upload("node1", data), 503, "unavailable")
        self.audit_file("node1", data)
        assert self.stored("node2", "blocks", cid_for(parts[0])) == parts[0]
        assert self.stored("node2", "blocks", block) is None
        assert self.audit("node2")["http_attempts"] == peer_before
        self.control([])
        repeated = self.upload("node1", data)
        assert repeated[0] == 200 and json.loads(repeated[2])["cid"] == cid
        assert [c["path"] for c in self.calls()] == ["/internal/blocks/" + cid_for(part) for part in parts] + ["/internal/manifests/" + cid]
        assert self.request("node2", "GET", "/internal/blocks/" + block)[2] == parts[-1]
        for node in ("node1", "node2"):
            self.audit_file(node, data)
        self.control([{"path": "/internal/blocks/", "method": "PUT", "drop": True, "times": 1}])
        acknowledged = self.upload("node1", data)
        assert acknowledged[0] == 200 and json.loads(acknowledged[2])["cid"] == cid
        calls = self.calls()
        assert len(calls) == 4 and calls[0]["forwarded_status"] == 204 and calls[1]["forwarded_status"] == 204
        for node in ("node1", "node2"):
            self.audit_file(node, data)
        assert self.audit("node2")["http_attempts"] == peer_before
        self.control([])
        # Correct CID but wrong expected length must not confirm a replica.
        short = b"short"
        assert self.request("node2", "PUT", "/internal/blocks/" + cid_for(short), short)[0] == 204
        wrong = serialize_manifest([cid_for(short)], 262144)
        self.error(self.request("node2", "PUT", "/internal/manifests/" + cid_for(wrong), wrong), 409, "conflict")
        assert self.stored("node2", "manifests", cid_for(wrong)) is None
        # Missing/corrupt chunk conflicts preserve a pre-existing manifest too.
        missing_raw = serialize_manifest([cid_for(b"not-present")], 11)
        self.error(self.request("node2", "PUT", "/internal/manifests/" + cid_for(missing_raw), missing_raw), 409, "conflict")
        assert self.stored("node2", "manifests", cid_for(missing_raw)) is None
        self.mutate("node2", "blocks", block, b"corrupt")
        self.error(self.request("node2", "PUT", "/internal/manifests/" + cid, raw), 409, "conflict")
        assert self.stored("node2", "manifests", cid) == raw
        self.mutate("node2", "blocks", block, parts[-1])
        self.record("recovery", missing_and_corrupt_repaired=True, peer_priority=[503, 502, 500], double_corrupt_no_success=True,
                    partial_retry=True, lost_ack_calls=len(calls), wrong_length=409)

    def input_contract(self) -> None:
        for method, path, status, code in (("GET", "/absent", 404, "not_found"), ("POST", "/files", 405, "method_not_allowed"),
                                           ("GET", "/blocks/invalid", 422, "invalid_request")):
            response = self.request("node1", method, path)
            self.error(response, status, code)
            if status == 405:
                assert "PUT" in response[1]["allow"]
        self.control([{"path": "/internal/blocks/", "method": "PUT", "status": 201}])
        self.error(self.upload("node1", b"must-not-confirm-201"), 502, "bad_gateway")
        assert len(self.calls()) == 1
        self.control([])
        before = self.count_objects("node1")
        body = b'--double\r\nContent-Disposition: form-data; name="file"; filename="a"\r\n\r\none\r\n--double\r\nContent-Disposition: form-data; name="file"; filename="b"\r\n\r\ntwo\r\n--double--\r\n'
        self.error(self.request("node1", "PUT", "/files", body, {"Content-Type": "multipart/form-data; boundary=double"}), 422, "invalid_request")
        after = self.count_objects("node1")
        assert before == after
        raw = b"x" * 262145
        self.error(self.request("node1", "PUT", "/internal/blocks/invalid", raw), 413, "too_large")
        for internal, seconds in ((True, 5), (False, 15)):
            path = "/internal/blocks/" + "a" * 64 if internal else "/files"
            connection = http.client.HTTPConnection("127.0.0.1", self.urls["node1"], timeout=seconds + 5)
            connection.putrequest("PUT", path)
            connection.putheader("Content-Length", "100")
            connection.endheaders()
            started = time.monotonic()
            connection.send(b"x")
            response = connection.getresponse()
            body = response.read()
            elapsed = time.monotonic() - started
            assert response.status == 408 and json.loads(body)["error"]["code"] == "request_timeout", (response.status, body)
            assert seconds <= elapsed < seconds + 3, elapsed
            connection.close()
            assert self.count_objects("node1") == after
            self.record("body_timeout", internal=internal, elapsed=elapsed, status=408,
                        actual_body_bytes_sent=1, declared_bytes=100, no_publication=True)

    def errors_and_time(self) -> None:
        self.input_contract()
        # 32 distinct blocks, each acknowledged after 1.1 seconds: the real soft
        # operation budget must stop the sequence, not reset for each object.
        self.control([{"path": "/internal/blocks/", "method": "PUT", "delay": 1.1}])
        started = time.monotonic()
        response = self.upload("node1", random.Random(30).randbytes(8388608))
        elapsed = time.monotonic() - started
        self.error(response, 504, "deadline_exceeded")
        # Refuse a new 2-second phase when less than 2 seconds remain.
        assert 28 <= elapsed < 36, elapsed
        calls = self.calls()
        assert len(calls) < 32 and not any("manifests" in c["path"] for c in calls)
        self.record("push_budget", elapsed=elapsed, status=504, calls=len(calls))
        # Keep a single response active beyond 30 seconds, with every network
        # read below the 2-second phase timeout. No mocked clock or reduced budget.
        cid = cid_for(b"budget-corrupt-local")
        self.mutate("node1", "blocks", cid, b"corrupt")
        self.control([{"path": "/internal/blocks/" + cid, "status": 200, "size": 32768, "drip": 1.01}])
        started = time.monotonic()
        self.error(self.request("node1", "GET", "/blocks/" + cid), 504, "deadline_exceeded")
        elapsed = time.monotonic() - started
        assert 30 <= elapsed < 34, elapsed
        assert len(self.calls()) == 1
        self.record("real_budget", elapsed=elapsed, status=504, calls=1, local_corrupt=True, priority_over_500=True)
        self.control([{"path": "/internal/blocks/", "status": 503, "headers": {"Retry-After": "1"}}])
        self.error(self.request("node1", "GET", "/blocks/" + "f" * 64), 503, "unavailable")
        calls = self.calls()
        assert len(calls) == 3 and all(b["at"] - a["at"] >= 1 for a, b in zip(calls, calls[1:]))
        self.control([])
        self.record("retry_after", calls=len(calls), gaps=[b["at"] - a["at"] for a, b in zip(calls, calls[1:])])
        self.control([{"path": "/internal/blocks/", "delay": 2.2, "status": 200, "raw": "late"}])
        started = time.monotonic()
        self.error(self.request("node1", "GET", "/blocks/" + "d" * 64), 503, "unavailable")
        elapsed = time.monotonic() - started
        assert 6 <= elapsed < 9 and len(self.calls()) == 3
        self.record("peer_read_timeout", phase_seconds=2, attempts=3, status=503, elapsed=elapsed)
        self.control([])

    def uploader_errors(self) -> None:
        for rule, status, code in (({"status": 413, "body": {"error": {"code": "too_large", "message": "test"}}}, 413, "too_large"),
                                    ({"status": 413, "raw": "not-json"}, 502, "bad_gateway"),
                                    ({"status": 200, "raw": "not-json"}, 502, "bad_gateway"),
                                    ({"status": 302, "body": {"cid": "a" * 64}}, 502, "bad_gateway"),
                                    ({"status": 200, "body": {"cid": "invalid"}}, 502, "bad_gateway")):
            self.control([{"path": "/files", **rule}])
            self.error(self.request("uploader", "POST", "/uploads"), status, code)
            assert len(self.calls()) == 1
        self.control([{"path": "/files", "status": 503, "headers": {"Retry-After": "1"}}])
        response = self.request("uploader", "POST", "/uploads")
        self.error(response, 503, "unavailable")
        assert response[1]["retry-after"] == "1" and len(self.calls()) == 1
        # Actual 60-second response timeout, with the generation slot occupied.
        self.control([{"path": "/files", "response_delay": 62}])
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            started = time.monotonic()
            future = pool.submit(self.request, "uploader", "POST", "/uploads", b'{"seed":73}',
                                 {"Content-Type": "application/json"})
            deadline = time.monotonic() + 5
            while not any(c["path"] == "/files" and c.get("forwarded_status") == 200
                          for c in self.calls()) and time.monotonic() < deadline:
                time.sleep(0.05)
            assert any(c["path"] == "/files" and c.get("forwarded_status") == 200 for c in self.calls())
            expected = generate_ppm(73)
            (self.artifacts / "uploader-timeout-original.ppm").write_bytes(expected)
            for node in ("node1", "node2"):
                self.audit_file(node, expected)
            response = self.request("uploader", "POST", "/uploads")
            self.error(response, 503, "unavailable")
            assert response[1]["retry-after"] == "1"
            for path in ("/health", "/docs", "/openapi.json"):
                assert self.request("uploader", "GET", path)[0] == 200
            self.error(future.result(timeout=70), 504, "deadline_exceeded")
            elapsed = time.monotonic() - started
            assert 60 <= elapsed < 65
            assert len([c for c in self.calls() if c["path"] == "/files"]) == 1
        self.control([])
        self.compose("stop", "fault")
        self.error(self.request("uploader", "POST", "/uploads"), 503, "unavailable")
        self.compose("start", "fault")
        self.ready("fault")
        self.record("uploader_errors", forwarded=413, invalid=502, refused=503, timeout=504, elapsed=elapsed,
                    overload=503, docs_available=True, node_upload_calls=1,
                    completed_sql_copies_despite_timeout=True, result_unknown_to_uploader=True)

    def persistence(self) -> None:
        data = b"persist-without-peer" * 20000
        response = self.upload("node1", data)
        assert response[0] == 200
        cid = json.loads(response[2])["cid"]
        for service, other in (("node1", "node2"), ("node2", "node1")):
            self.compose("stop", other)
            self.compose("restart", service)
            self.ready(service)
            self.control([])
            count = self.audit(service)["http_attempts"]
            response = self.request(service, "GET", "/files/" + cid)
            assert response[0] == 200 and response[2] == data
            assert self.calls() == []
            after = self.audit(service)["http_attempts"]
            assert after == count
            self.audit_file(service, data)
            self.record("persistence", service=service, peer_stopped=other, bytes_equal=True,
                        proxy_calls=0, outgoing_http_attempts=0)
            # Restart only this node's database, not the application process.
            identity = json.loads(self.command(["docker", "inspect", self.container(service)]))[0]
            pid = self.audit(service)["pid"]
            database = "postgres" + service[-1]
            self.compose("restart", database)
            self.ready(service)
            current = json.loads(self.command(["docker", "inspect", self.container(service)]))[0]
            assert current["Id"] == identity["Id"]
            assert current["State"]["Pid"] == identity["State"]["Pid"]
            assert current["State"]["StartedAt"] == identity["State"]["StartedAt"]
            assert self.audit(service)["pid"] == pid
            response = self.request(service, "GET", "/files/" + cid)
            assert response[0] == 200 and response[2] == data
            assert self.audit(service)["http_attempts"] == count
            self.audit_file(service, data)
            self.record("database_persistence", service=service, database=database,
                        peer_stopped=other, same_container=True, same_pid=True,
                        same_started_at=True, outgoing_http_attempts=0, bytes_equal=True)
            self.compose("start", other)
            self.ready(other)
        for service in ("node1", "node2", "uploader"):
            for path in ("/docs", "/openapi.json"):
                assert self.request(service, "GET", path)[0] == 200
        self.record("documentation", services=3, status=200)

    def verify_regressions(self) -> None:
        """Exercise the reported malformed inputs/responses over real HTTP."""
        self.control([])
        response = self.request("node1", "PUT", "/files", b"--x--", {"Content-Type": "multipart/form-data"})
        self.error(response, 422, "invalid_request")
        raw = b'{"chunk_size":262144,"chunks":[],"size":' + b"9" * 5000 + b',"version":1}'
        self.error(self.request("node1", "PUT", "/internal/manifests/" + cid_for(raw), raw), 422, "invalid_request")
        assert self.stored("node1", "manifests", cid_for(raw)) is None
        cases = [
            {"status": 404, "raw": "not-json"},
            {"status": 409, "body": {"error": {}}},
            {"status": 422, "body": {"error": {"code": "arbitrary", "message": "oops"}}},
            {"status": 418, "body": {}},
            {"status": 503, "raw": "not-json"},
            {"status": 200, "raw": "bad-gzip", "headers": {"Content-Encoding": "gzip"}},
        ]
        for index, rule in enumerate(cases):
            cid = cid_for(f"malformed-peer-{index}".encode())
            self.control([{"path": "/internal/blocks/" + cid, **rule}])
            self.error(self.request("node1", "GET", "/blocks/" + cid), 502, "bad_gateway")
            assert len(self.calls()) == 1
            assert self.stored("node1", "blocks", cid) is None
        self.control([])
        for service in ("node1", "node2", "uploader"):
            schema = json.loads(self.request(service, "GET", "/openapi.json")[2])
            paths = schema["paths"]
            if service != "uploader":
                assert paths["/files"]["put"]["requestBody"]["content"]["multipart/form-data"]["schema"]["required"] == ["file"]
                for path in ("/files/{cid}", "/blocks/{cid}", "/internal/blocks/{cid}"):
                    assert set(paths[path]["get"]["responses"]["200"]["content"]) == {"application/octet-stream"}
                for kind in ("blocks", "manifests"):
                    responses = paths[f"/internal/{kind}/{{cid}}"]["put"]["responses"]
                    assert "204" in responses and "200" not in responses
            for item in paths.values():
                for operation in item.values():
                    error = operation["responses"]["422"]["content"]["application/json"]["schema"]
                    assert error["required"] == ["error"]
        self.record("verify_regressions", multipart=422, huge_integer=422, malformed_peer=502,
                    malformed_cases=len(cases), attempts_each=1, no_invalid_publication=True, openapi_schemas=True)

    def finish(self, success: bool) -> None:
        (self.artifacts / "compose.log").write_text(self.compose("logs", "--no-color", check=False))
        for node in ("node1", "node2"):
            output = self.compose("exec", "-T", node, "python", "-c",
                                  "from pathlib import Path; print(Path('/tmp/ipfs-test-audit.json').read_text())",
                                  check=False)
            if success:
                assert json.loads(output)["leases"] == 0
            (self.artifacts / f"{node}-audit.json").write_text(output)
        for path in self.artifacts.rglob("*"):
            if path.is_file() and "secrets" not in path.relative_to(self.artifacts).parts:
                data = path.read_bytes()
                assert not any(value.encode() in data for value in self.secret_values), "secret leak in artifacts"
        if success:
            self.compose("down")  # Deliberately never remove volumes.
        volumes = self.command(["docker", "volume", "ls", "--filter",
                                f"label=com.docker.compose.project={self.project}", "--format", "{{.Name}}"])
        (self.artifacts / "retained-volumes.json").write_text(json.dumps(volumes.splitlines(), indent=2))
        self.verify_saved_image()
        print(f"Artifacts: {self.artifacts}; volumes retained; success={success}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=(
        "startup", "failure", "copies", "recovery", "concurrent", "persistence", "limits", "group6", "all",
        "db-runtime", "db-crashes", "db-replica", "db-network", "db-uploader", "w1", "group7",
        "w3-before", "w3-after", "group8",
    ), default="failure", help="group6: copies/regression; group7: DB/resource/network failures; "
            "group8: both real uncertain COMMIT outcomes (w3-before/w3-after separately); "
            "failure and w1 use separate projects")
    parser.add_argument("--saved-image", help="Use this local image for all services without build or pull")
    parser.add_argument("--expected-image-id", help="Required full sha256 image ID for --saved-image")
    args = parser.parse_args()
    if bool(args.saved_image) != bool(args.expected_image_id):
        parser.error("--saved-image and --expected-image-id must be used together")
    runtime_scenarios = {"db-runtime", "db-crashes", "db-replica", "db-network", "db-uploader", "w1", "group7"}
    w3_scenarios = {"w3-before", "w3-after", "group8"}
    profile = ("w3" if args.scenario in w3_scenarios else
               "w1" if args.scenario == "w1" else
               "runtime" if args.scenario in runtime_scenarios else "normal")
    run = Run(args.saved_image, args.expected_image_id, profile=profile)
    print(f"Project: {run.project}; artifacts: {run.artifacts}", flush=True)
    success = False
    try:
        run.start()
        if args.scenario == "startup":
            assert all(run.request(service, "GET", "/health")[0] == 200
                       for service in ("node1", "node2", "uploader", "fault"))
            assert run.request("fault", "POST", "/control", b'{"relay":{"action":"status"}}')[0] == 400
            assert int(run.exec("fault", "import socket; s=socket.socket(); "
                               "print(s.connect_ex(('127.0.0.1',15432))); s.close()")) != 0
            run.record("group5_runner_start", healthy=True, fault_uses_application_image=True,
                       test_relay_disabled=True, db_listener_absent=True)
        elif args.scenario == "failure":
            run.failure()
        elif args.scenario == "copies":
            run.copies()
        elif args.scenario == "recovery":
            run.recovery()
        elif args.scenario == "concurrent":
            run.concurrent()
        elif args.scenario == "persistence":
            run.persistence()
        elif args.scenario == "limits":
            run.boundaries()
            run.input_contract()
            run.verify_regressions()
        elif args.scenario == "group6":
            run.copies()
            run.recovery()
            run.concurrent()
            run.persistence()
            run.boundaries()
            run.input_contract()
            run.verify_regressions()
            run.uploader()
        elif args.scenario in runtime_scenarios:
            if args.scenario in ("db-runtime", "group7"):
                run.db_short_outage()
                for case in ("timeouts", "pool", "slow"):
                    run.runtime_case(case)
            if args.scenario in ("db-crashes", "group7"):
                run.db_crashes()
            if args.scenario in ("db-replica", "group7"):
                run.db_replica_recovery()
            if args.scenario in ("db-network", "group7"):
                run.db_network_contract()
            if args.scenario in ("db-uploader", "group7"):
                run.db_uploader()
            if args.scenario == "w1":
                run.w1()
        elif args.scenario in w3_scenarios:
            modes = ("before", "after") if args.scenario == "group8" else (args.scenario.removeprefix("w3-"),)
            run.uncertain_commit(modes)
        if args.scenario == "all":
            run.failure()
            run.copies()
            run.uploader()
            run.boundaries()
            run.concurrent()
            run.recovery()
            run.errors_and_time()
            run.uploader_errors()
            run.persistence()
            run.verify_regressions()
        success = True
    finally:
        run.finish(success)


if __name__ == "__main__":
    main()
