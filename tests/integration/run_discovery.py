"""One-command late-join demonstration; isolated resources, no volume deletion."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import secrets
import time

from run_acceptance import ROOT, Run, require_stopped, use_saved_image
from postgres_stand import create_secret_files


class DiscoveryRun(Run):
    """Reuse HTTP, Docker command logging and artifact helpers, not fault tests."""

    def start(self) -> None:
        self.verify_saved_image()
        directory = self.artifacts / "secrets"
        self.secret_values = list(create_secret_files(directory).values())
        for kind in ("admin", "app"):
            value = secrets.token_urlsafe(32)
            path = directory / f"postgres3_{kind}_password"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(value + "\n")
            path.chmod(0o444)
            self.secret_values.append(value)
        self.env["IPFS_SECRETS_DIR"] = str(directory)
        config = json.loads(self.command([
            "docker", "compose", "-f", "compose.yaml", "-f", "compose.replica.yaml",
            "config", "--format", "json",
        ]))
        config["name"] = self.project
        for name, service in config["services"].items():
            if name.startswith("node") or name == "uploader":
                service["ports"] = [{"target": 8000, "published": "0", "host_ip": "127.0.0.1"}]
            else:
                assert not service.get("ports")
        for resource in (*config["volumes"].values(), *config.get("networks", {}).values()):
            resource.pop("name", None)
        use_saved_image(config, self.saved_image)
        self.config.write_text(json.dumps(config, indent=2))
        self.compose("config", "--quiet")
        self.compose("up", "-d", "--no-build", "--pull", "never", "--wait",
                     "--wait-timeout", "120", "node1", "node2", "uploader")
        for name in ("node1", "node2", "uploader"):
            self.ready(name)
        self.wait_members(2)

    def wait_members(self, count: int) -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            status, _, body = self.request("node1", "GET", "/internal/peers")
            assert status == 200
            members = json.loads(body)["peers"]
            if len(members) == count:
                self.record("membership", peers=members)
                return
            time.sleep(0.2)
        raise AssertionError(f"registry did not discover {count} nodes")

    def scenario(self) -> None:
        old = random.Random(21).randbytes(262144 + 123)
        (self.artifacts / "old-original.bin").write_bytes(old)
        status, _, body = self.upload("node1", old)
        assert status == 200, body
        old_cid = json.loads(body)["cid"]
        assert self.request("node2", "GET", f"/internal/manifests/{old_cid}")[0] == 200
        self.record("replicated_before_read", node="node2", cid=old_cid)
        before = {
            name: json.loads(self.command(["docker", "inspect", self.container(name)]))[0]
            for name in ("node1", "node2")
        }
        assert not self.compose("ps", "--all", "-q", "node3")
        self.compose("up", "-d", "--no-build", "--pull", "never", "--wait",
                     "--wait-timeout", "120", "node3")
        self.ready("node3")
        self.wait_members(3)
        for name, previous in before.items():
            current = json.loads(self.command(["docker", "inspect", self.container(name)]))[0]
            assert (current["Id"], current["State"]["StartedAt"], current["State"]["Pid"]) == (
                previous["Id"], previous["State"]["StartedAt"], previous["State"]["Pid"])
        info = json.loads(self.command([
            "docker", "inspect", *[self.container(f"postgres{i}") for i in (1, 2, 3)],
        ]))
        volumes = [next(m["Name"] for m in c["Mounts"] if m["Type"] == "volume") for c in info]
        assert len(set(volumes)) == 3 and all(v.startswith(self.project + "_") for v in volumes)
        assert all(not c["HostConfig"]["PortBindings"] for c in info)
        self.record("late_join", no_existing_node_restart=True, independent_volumes=volumes)
        assert self.request("node3", "GET", f"/internal/manifests/{old_cid}")[0] == 404
        status, _, recovered = self.request("node3", "GET", f"/files/{old_cid}")
        (self.artifacts / "old-recovered.bin").write_bytes(recovered)
        assert status == 200 and recovered == old
        self.record("old_file_on_demand", cid=old_cid, no_automatic_transfer=True, bytes_equal=True)
        new = random.Random(22).randbytes(2 * 262144 + 77)
        (self.artifacts / "new-original.bin").write_bytes(new)
        status, _, body = self.upload("node1", new)
        assert status == 200, body
        cid = json.loads(body)["cid"]
        # No request to node3 between upload success and stopping both sources.
        for name in ("node1", "node2"):
            container = self.container(name)
            self.command(["docker", "stop", container])
            state = json.loads(self.command(["docker", "inspect", container]))[0]["State"]
            require_stopped(state)
            self.record("source_stopped", node=name, running=state["Running"], status=state["Status"])
        status, _, recovered = self.request("node3", "GET", f"/files/{cid}")
        (self.artifacts / "new-recovered.bin").write_bytes(recovered)
        assert status == 200 and recovered == new
        self.record("new_file_after_sources_stopped", cid=cid, bytes_equal=True,
                    sha256=hashlib.sha256(new).hexdigest(), no_replica_preparation=True)

    def finish(self, success: bool) -> None:
        (self.artifacts / "compose.log").write_text(self.compose("logs", "--no-color", check=False))
        for path in self.artifacts.rglob("*"):
            if path.is_file() and "secrets" not in path.relative_to(self.artifacts).parts:
                assert not any(value.encode() in path.read_bytes() for value in self.secret_values)
        if success:
            self.compose("down")  # Keep all independent PostgreSQL volumes.
        volumes = self.command(["docker", "volume", "ls", "--filter",
                                f"label=com.docker.compose.project={self.project}", "--format", "{{.Name}}"])
        (self.artifacts / "retained-volumes.json").write_text(json.dumps(volumes.splitlines(), indent=2))
        self.verify_saved_image()
        print(f"Artifacts: {self.artifacts}; volumes retained; success={success}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--saved-image", default="simplified-ipfs-storage:0.1.0")
    args = parser.parse_args()
    # Pin this run to the already built local image; never build or pull implicitly.
    import subprocess
    image_id = subprocess.check_output(
        ["docker", "image", "inspect", args.saved_image, "--format", "{{.Id}}"], text=True,
    ).strip()
    run = DiscoveryRun(args.saved_image, image_id)
    print(f"Project: {run.project}; artifacts: {run.artifacts}", flush=True)
    success = False
    try:
        run.start()
        run.scenario()
        success = True
    finally:
        run.finish(success)


if __name__ == "__main__":
    main()
