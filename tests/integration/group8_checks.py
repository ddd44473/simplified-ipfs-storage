"""Both real W3 outcomes; only the generated test project's DB is touched."""

from __future__ import annotations

import json
import random

from ipfs_node.content import cid_for, manifest_for_data


class Group8Checks:
    def relay_command(self, action: str, mode: str | None = None) -> dict:
        command = {"action": action}
        if mode is not None:
            command["mode"] = mode
        response = self.request("fault", "POST", "/control", json.dumps({"relay": command}).encode())
        assert response[0] == 200, "test relay control rejected"
        return json.loads(response[2])

    def uncertain_commit(self, modes: tuple[str, ...] = ("before", "after")) -> None:
        assert self.profile == "w3"
        config = json.loads(self.config.read_text())
        node_env = config["services"]["node1"]["environment"]
        assert node_env["IPFS_DB_HOST"] == "fault" and node_env["IPFS_DB_PORT"] == "15432"
        assert node_env["IPFS_DB_SSLMODE"] == "disable" and node_env["PGGSSENCMODE"] == "disable"
        assert config["services"]["fault"]["environment"] == {"IPFS_TEST_COMMIT_RELAY": "1"}
        assert all(port["target"] == 8000 for port in config["services"]["fault"]["ports"])
        assert not config["services"]["fault"].get("secrets")
        previous = b"W3 previously confirmed independent copies"
        assert self.upload("node1", previous)[0] == 200
        identities = {node: self.identity(node) for node in ("node1", "node2")}
        for mode in modes:
            assert mode in ("before", "after")
            data = random.Random(831 if mode == "before" else 832).randbytes(2 * 262144 + 137)
            (self.artifacts / f"w3-{mode}-original.bin").write_bytes(data)
            raw, parts = manifest_for_data(data)
            cid, block = cid_for(raw), cid_for(parts[0])
            # Fresh row in BOTH databases; no repeated/earlier CID can hide the outcome.
            for node in ("node1", "node2"):
                assert self.stored(node, "blocks", block) is None
                assert self.stored(node, "manifests", cid) is None
            attempts_before = self.audit("node1")["http_attempts"]
            armed = self.relay_command("arm", mode)
            assert armed["armed"] and armed["pending"] and armed["mode"] == mode
            response = self.upload("node1", data)
            self.error(response, 503, "unavailable")
            assert "retry-after" not in response[1]
            def completed() -> dict | None:
                value = self.relay_command("status")
                return value if not value.get("pending") else None
            facts = self.wait_condition(completed, timeout=10)
            assert not facts["armed"] and facts["sequence"] == armed["sequence"]
            assert facts["injected"] and "failure" not in facts
            assert facts["query_commit"] and facts["scram"] and facts["backend_pid"] > 0
            assert facts["commit_response_bytes_forwarded"] == 0
            expected_commit = mode == "after"
            assert facts["commit_forwarded"] == facts["command_complete"] == facts["ready_idle"] == expected_commit
            if expected_commit:
                assert facts["held_frames"] >= 2 and facts["held_bytes"] >= 18
            else:
                assert facts["held_frames"] == facts["held_bytes"] == 0
            assert self.audit("node1")["http_attempts"] == attempts_before
            # Wait for the EXACT backend's disappearance, not a race to terminate it.
            backend = int(facts["backend_pid"])
            self.wait_condition(lambda: int(self.sql("node1",
                f"SELECT count(*) FROM pg_stat_activity WHERE pid={backend};")) == 0, timeout=10)
            self.no_transactions("node1")
            self.no_transactions("node2")
            rows = self.rows("node1", "blocks", [block])
            assert len(rows) == int(expected_commit)
            assert self.stored("node1", "blocks", block) == (parts[0] if expected_commit else None)
            assert self.stored("node2", "blocks", block) is None
            # No local SQL replay can finish the upload behind the failed response.
            assert self.stored("node1", "manifests", cid) is None
            for part in parts[1:]:
                assert self.stored("node1", "blocks", cid_for(part)) is None
            for node in ("node1", "node2"):
                self.audit_file(node, previous)
            self.record("W3_" + mode, relay=facts, first_http=503, target_block=block,
                        expected_file_cid=cid, sql_rows_before_retry=len(rows),
                        exact_bytes=expected_commit, old_backend_gone=True,
                        no_open_transactions=True, no_sql_replay=True, prior_copies_preserved=True)
            disarmed = self.relay_command("disarm")
            assert not disarmed["armed"] and not disarmed["pending"]
            self.ready("node1")
            repeated = self.upload("node1", data)
            assert repeated[0] == 200 and json.loads(repeated[2])["cid"] == cid
            copies = {node: self.audit_file(node, data) for node in ("node1", "node2")}
            for node in ("node1", "node2"):
                assert self.identity(node) == identities[node]
                self.no_transactions(node)
                downloaded = self.request(node, "GET", "/files/" + cid)
                assert downloaded[0] == 200 and downloaded[2] == data
                (self.artifacts / f"w3-{mode}-{node}-download.bin").write_bytes(downloaded[2])
            status = self.relay_command("status")
            assert status == disarmed, "one-shot injection changed during explicit retry"
            self.record("W3_" + mode + "_retry", status=200, cid=cid, copies=copies,
                        one_row_per_cid=True, exact_downloads=True, same_node_processes=True)
